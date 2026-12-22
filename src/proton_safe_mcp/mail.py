"""Loopback-only IMAP client for Proton Mail Bridge with zero SMTP or permanent deletion."""

from __future__ import annotations

import contextlib
import datetime
import hashlib
import html
import imaplib
import re
import ssl
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from email import policy
from email.header import decode_header, make_header
from email.message import EmailMessage, Message
from email.parser import BytesParser
from email.utils import make_msgid, parsedate_to_datetime
from pathlib import Path
from typing import Any

from .addresses import validate_address
from .bulk_move import (
    HEADER_FETCH_BATCH_SIZE,
    MAX_PLAN_MATCHES,
    MAX_PLAN_SAMPLES,
    MOVE_BATCH_SIZE,
    BulkMovePlanStore,
    BulkUndoLog,
    build_chained_from_search_criteria,
    compile_from_filters,
    evenly_spaced_samples,
    extract_parsed_from_addresses,
    parse_internaldate_utc,
    parse_iso_date_bound,
    parse_rfc5322_date_utc,
    parse_unsubscribe_headers,
    resolve_message_timestamp,
    validate_bulk_source_folder,
    validate_bulk_target_folder,
    validate_subject_terms,
)
from .config import Settings
from .errors import BridgeError, ProtonMCPError
from .message_ids import build_references, parse_message_ids, validate_message_id
from .pdf_render import MAX_RENDERED_PDF_PAGES, render_email_receipt_pdf
from .platform_services import PrivacyError, services
from .received_attachments import (
    ReceivedAttachmentTextExtractor,
    is_pdf_attachment,
    validate_pdf_bytes,
)
from .sanitize import (
    html_to_plain_text,
    parse_authentication_results,
    strip_untrusted_text,
    truncate_text,
    wrap_untrusted_content,
)
from .secrets import get_bridge_password
from .tls_pin import build_pinned_ssl_context, load_pinned_certificate, verify_peer_certificate

MAX_SUBJECT_CHARS = 998
MAX_THREAD_SEARCH_IDS = 25
MAX_THREAD_CANDIDATE_FETCHES = 100
RAW_FETCH_OVERHEAD_BYTES = 2 * 1024 * 1024

REPLY_THREADING_NOTICE = (
    "Proton Bridge does not preserve reply threading when saving drafts. "
    "To reply in the existing conversation, open the original message in Proton Mail, "
    "choose Reply or Reply all, and paste the prepared body. A draft saved through this "
    "tool may appear separately; do not report it as attached to the conversation."
)

# Bound at import time so handlers keep catching the real protocol errors even when
# imaplib.IMAP4 is replaced by a test double.
_IMAP_ABORT = imaplib.IMAP4.abort
_IMAP_ERROR = imaplib.IMAP4.error

_IMAP_MONTHS = (
    "Jan",
    "Feb",
    "Mar",
    "Apr",
    "May",
    "Jun",
    "Jul",
    "Aug",
    "Sep",
    "Oct",
    "Nov",
    "Dec",
)
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_LIST_ENTRY_RE = re.compile(r' (?:"[^"]*"|NIL) (?:"((?:[^"\\]|\\.)*)"|([^ ]+))$')
_RFC822_SIZE_RE = re.compile(r"RFC822\.SIZE\s+(\d+)", re.IGNORECASE)
_FLAGS_RE = re.compile(r"FLAGS\s*\(([^)]*)\)", re.IGNORECASE)
_UID_TOKEN_RE = re.compile(r"\bUID\s+(\d+)\b", re.IGNORECASE)
_EPOCH_MIN_UTC = datetime.datetime.min.replace(tzinfo=datetime.UTC)
_EPOCH_MAX_UTC = datetime.datetime.max.replace(tzinfo=datetime.UTC)
_WINDOWS_RESERVED_STEMS = frozenset(
    {
        "con",
        "prn",
        "aux",
        "nul",
        *(f"com{index}" for index in range(1, 10)),
        *(f"lpt{index}" for index in range(1, 10)),
    }
)

SslContextBuilder = Callable[[], tuple[ssl.SSLContext, Callable[[Any], None] | None]]


def _body_as_html(body_text: str) -> str:
    """Render a plain-text body as minimal escaped HTML for Proton's rich-text composer."""
    normalized = body_text.replace("\r\n", "\n").replace("\r", "\n")
    paragraphs = re.split(r"\n(?:[\t ]*\n)+", normalized)
    blocks = "".join(
        "<p>" + "<br>".join(html.escape(line) for line in paragraph.split("\n")) + "</p>"
        for paragraph in paragraphs
    )
    return f"<html><body>{blocks}</body></html>"


def _header_text(message: Message, name: str) -> str:
    """Return one header as stripped text, or empty text when the stdlib cannot parse it."""
    try:
        return str(message.get(name, "")).strip()
    except (IndexError, ValueError, TypeError):
        return ""


def _threadable_message_id(message: Message) -> str:
    """Return a validated bracketed Message-ID from ``message``, or empty text when unusable."""
    try:
        return validate_message_id(_header_text(message, "Message-ID"))
    except ProtonMCPError:
        return ""


def _decode_header(value: str | None) -> str:
    if not value:
        return ""
    try:
        return str(make_header(decode_header(value)))
    except (LookupError, UnicodeDecodeError, ValueError, IndexError):
        return value


def _clean_header(value: object) -> str:
    if value is None:
        return ""
    try:
        raw = value if isinstance(value, str) else str(value)
    except (IndexError, ValueError, TypeError):
        return ""
    decoded = _decode_header(raw)
    return re.sub(r"\s+", " ", strip_untrusted_text(decoded)).strip()


def _clean_filename(raw_name: str | None) -> str:
    if not raw_name:
        return "unnamed"
    cleaned = _clean_header(raw_name)
    return cleaned or "unnamed"


def _quarantine_stem(raw_name: str | None, *, default: str = "attachment") -> str:
    cleaned = _clean_filename(raw_name) if raw_name else ""
    leaf = cleaned.replace("\\", "/").split("/")[-1]
    if leaf.lower().endswith(".pdf"):
        leaf = leaf[:-4]
    safe = re.sub(r"[^A-Za-z0-9_-]+", "_", leaf)
    safe = re.sub(r"_+", "_", safe).strip("_-")[:64].rstrip("_-")
    if not safe or safe.lower() in _WINDOWS_RESERVED_STEMS:
        return default
    return safe


def _write_quarantine_pdf(
    quarantine_dir: Path,
    stem: str,
    pdf_bytes: bytes,
) -> tuple[Path, str, str]:
    sha256_hex = hashlib.sha256(pdf_bytes).hexdigest()
    quarantine_filename = f"{stem}-{sha256_hex[:12]}.pdf"
    platform = services()
    try:
        platform.ensure_private_directory(quarantine_dir)
        destination = quarantine_dir / quarantine_filename
        if destination.parent != quarantine_dir:
            raise BridgeError("Invalid quarantine destination", code="QUARANTINE_WRITE_FAILED")
        platform.write_private_file(destination, pdf_bytes)
    except PrivacyError as exc:
        raise BridgeError(
            "Quarantine directory is not private or writable",
            code="QUARANTINE_PERMISSIONS",
        ) from exc
    return destination, quarantine_filename, sha256_hex


def _safe_folder(folder: str) -> str:
    if not folder or "\r" in folder or "\n" in folder or len(folder) > 255:
        raise BridgeError("Invalid mailbox name")
    return folder.replace("\\", "\\\\").replace('"', '\\"')


def _safe_search_text(value: str) -> str:
    if "\r" in value or "\n" in value or len(value) > 500:
        raise BridgeError("Invalid IMAP search text")
    # imaplib sends this as a quoted argument; escaping prevents criteria injection.
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _require_non_blank_filter(name: str, value: str) -> str:
    if not value.strip():
        raise BridgeError(f"{name} must not be empty")
    return _safe_search_text(value)


def _format_imap_date(name: str, value: str) -> str:
    if _ISO_DATE_RE.fullmatch(value) is None:
        raise BridgeError(f"{name} must be an ISO date (YYYY-MM-DD)")
    try:
        parsed = datetime.date.fromisoformat(value)
    except ValueError as exc:
        raise BridgeError(f"{name} must be a valid calendar date (YYYY-MM-DD)") from exc
    return f"{parsed.day:02d}-{_IMAP_MONTHS[parsed.month - 1]}-{parsed.year:04d}"


def _require_uid(uid: str) -> None:
    if not uid.isdigit():
        raise BridgeError("uid must contain digits only")


def _require_range(name: str, value: int, minimum: int, maximum: int) -> None:
    if not minimum <= value <= maximum:
        raise BridgeError(f"{name} must be between {minimum} and {maximum}")


def _capability_name(value: object) -> str:
    if isinstance(value, bytes):
        return value.decode("ascii", errors="ignore").upper()
    return str(value).upper()


def _extract_fetch_metadata(data: list[Any] | None) -> str:
    if not data:
        return ""
    chunks: list[bytes] = []
    for item in data:
        if isinstance(item, bytes):
            chunks.append(item)
        elif isinstance(item, tuple) and len(item) >= 1 and isinstance(item[0], bytes):
            chunks.append(item[0])
    return b" ".join(chunks).decode(errors="replace")


def _parse_imap_flags(metadata: str) -> frozenset[str]:
    tokens: set[str] = set()
    for match in _FLAGS_RE.finditer(metadata):
        for flag in match.group(1).split():
            tokens.add(flag.lower())
    return frozenset(tokens)


def _parse_message_sort_date(date_text: str) -> tuple[int, datetime.datetime]:
    if date_text:
        try:
            dt = parsedate_to_datetime(date_text)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=datetime.UTC)
            else:
                dt = dt.astimezone(datetime.UTC)
            return (0, dt)
        except (TypeError, ValueError, IndexError, OverflowError):
            pass
    return (1, datetime.datetime.min.replace(tzinfo=datetime.UTC))


def _render_message_envelope_and_body(message: Message, bounded_body: str) -> tuple[str, str, str]:
    from_hdr = _clean_header(_header_text(message, "From"))
    to_hdr = _clean_header(_header_text(message, "To"))
    cc_hdr = _clean_header(_header_text(message, "Cc"))
    reply_to_hdr = _clean_header(_header_text(message, "Reply-To"))
    subject_hdr = _clean_header(_header_text(message, "Subject"))
    date_hdr = _clean_header(_header_text(message, "Date"))
    message_id = _threadable_message_id(message)

    lines = [
        f"From: {from_hdr}",
        f"To: {to_hdr}",
    ]
    if cc_hdr:
        lines.append(f"Cc: {cc_hdr}")
    if reply_to_hdr:
        lines.append(f"Reply-To: {reply_to_hdr}")
    lines.append(f"Date: {date_hdr}")
    lines.append(f"Subject: {subject_hdr}")
    if message_id:
        lines.append(f"Message-ID: {message_id}")
    rendered = "\n".join(lines) + "\n\n" + bounded_body
    return rendered, from_hdr, subject_hdr


class ProtonBridgeClient:
    def __init__(
        self,
        settings: Settings,
        received_attachment_extractor: ReceivedAttachmentTextExtractor | None = None,
        ssl_context_builder: SslContextBuilder | None = None,
        bulk_plan_store: BulkMovePlanStore | None = None,
    ) -> None:
        self.settings = settings
        self.received_attachment_extractor = (
            received_attachment_extractor or ReceivedAttachmentTextExtractor()
        )
        self.ssl_context_builder = ssl_context_builder
        self.bulk_plan_store = bulk_plan_store or BulkMovePlanStore()

    @property
    def _max_raw_fetch_bytes(self) -> int:
        return self.settings.max_received_attachment_bytes + RAW_FETCH_OVERHEAD_BYTES

    @contextmanager
    def connection(self, *, password: str | None = None) -> Iterator[imaplib.IMAP4]:
        """Open an authenticated loopback IMAP session with pinned STARTTLS verification.

        ``password`` lets setup verify a candidate credential in memory before storing it.
        Peer certificate verification runs immediately after STARTTLS and before LOGIN so a
        mismatched Bridge certificate never receives the Bridge password.
        """
        if password is None:
            password = get_bridge_password(self.settings.bridge_user)
        client: imaplib.IMAP4 | None = None
        try:
            if self.ssl_context_builder is not None:
                context, peer_verifier = self.ssl_context_builder()
            else:
                pinned = load_pinned_certificate(self.settings.pinned_cert_path)
                context = build_pinned_ssl_context(pinned)

                def _verify_pinned_peer(sock: Any) -> None:
                    verify_peer_certificate(sock, pinned)

                peer_verifier = _verify_pinned_peer

            client = imaplib.IMAP4(self.settings.bridge_host, self.settings.imap_port, timeout=30)
            try:
                status, _ = client.starttls(ssl_context=context)
            except _IMAP_ERROR as exc:
                raise BridgeError(
                    "Proton Bridge refused STARTTLS", code="BRIDGE_TLS_FAILED"
                ) from exc
            if status != "OK":
                raise BridgeError("Proton Bridge refused STARTTLS", code="BRIDGE_TLS_FAILED")
            if peer_verifier is not None:
                peer_verifier(client.sock)
            try:
                status, _ = client.login(self.settings.bridge_user, password)
            except _IMAP_ABORT:
                # A dropped connection is a transport fault, so let the outer handler report
                # it with BRIDGE_CONNECTION_FAILED.
                raise
            except _IMAP_ERROR as exc:
                raise BridgeError("Proton Bridge login failed", code="BRIDGE_AUTH_FAILED") from exc
            if status != "OK":
                raise BridgeError("Proton Bridge login failed", code="BRIDGE_AUTH_FAILED")
            # Proton Mail Bridge advertises MOVE and UIDPLUS only after LOGIN, while stdlib
            # imaplib caches capabilities before authentication. Refresh post-login capabilities.
            cap_fn = getattr(client, "capability", None)
            if callable(cap_fn):
                cap_status, cap_data = cap_fn()
                if cap_status == "OK" and cap_data:
                    refreshed = tuple(
                        dict.fromkeys(
                            raw_tok.decode("ascii", errors="ignore").upper()
                            for entry in cap_data
                            if isinstance(entry, bytes)
                            for raw_tok in entry.split()
                        )
                    )
                    if refreshed:
                        client.capabilities = refreshed
            capabilities = {_capability_name(item) for item in client.capabilities}
            if "UTF8=ACCEPT" in capabilities:
                client.enable("UTF8=ACCEPT")
            yield client
        except ssl.SSLCertVerificationError as exc:
            raise BridgeError(
                "Proton Bridge TLS certificate mismatch", code="BRIDGE_TLS_MISMATCH"
            ) from exc
        except ssl.SSLError as exc:
            raise BridgeError("Proton Bridge TLS error", code="BRIDGE_TLS_FAILED") from exc
        except _IMAP_ABORT as exc:
            raise BridgeError(
                "Proton Bridge connection closed unexpectedly", code="BRIDGE_CONNECTION_FAILED"
            ) from exc
        except _IMAP_ERROR as exc:
            raise BridgeError(
                "Proton Bridge IMAP protocol error", code="BRIDGE_CONNECTION_FAILED"
            ) from exc
        except (OSError, UnicodeError) as exc:
            raise BridgeError("Proton Bridge connection failed", code="BRIDGE_UNREACHABLE") from exc
        finally:
            if client is not None:
                with contextlib.suppress(OSError, _IMAP_ERROR):
                    client.logout()

    def probe(self, *, password: str | None = None) -> None:
        """Prove the credential works without selecting or touching any mailbox."""
        with self.connection(password=password) as client:
            status, _ = client.noop()
            if status != "OK":
                raise BridgeError(
                    "Proton Bridge did not answer NOOP", code="BRIDGE_CONNECTION_FAILED"
                )

    def list_folders(self) -> list[str]:
        with self.connection() as client:
            return self._list_folders_in_session(client)

    def search_messages(
        self,
        *,
        folder: str = "INBOX",
        query: str | None = None,
        from_address: str | None = None,
        to_address: str | None = None,
        subject: str | None = None,
        since: str | None = None,
        before: str | None = None,
        unread_only: bool = False,
        starred_only: bool = False,
        limit: int = 20,
    ) -> dict[str, Any]:
        _require_range("limit", limit, 1, 100)
        _safe_folder(folder)

        criteria: list[str] = []
        if unread_only:
            criteria.append("UNSEEN")
        if starred_only:
            criteria.append("FLAGGED")
        if from_address is not None:
            criteria.extend(("FROM", _require_non_blank_filter("from_address", from_address)))
        if to_address is not None:
            criteria.extend(("TO", _require_non_blank_filter("to_address", to_address)))
        if subject is not None:
            criteria.extend(("SUBJECT", _require_non_blank_filter("subject", subject)))
        if since is not None:
            criteria.extend(("SINCE", _format_imap_date("since", since)))
        if before is not None:
            criteria.extend(("BEFORE", _format_imap_date("before", before)))
        if query is not None:
            criteria.extend(("TEXT", _require_non_blank_filter("query", query)))
        if not criteria:
            criteria.append("ALL")

        with self.connection() as client:
            self._select(client, folder)
            status, data = client.uid("SEARCH", *criteria)
            if status != "OK":
                raise BridgeError("Unable to search messages")
            raw_uids = data[0] if data and isinstance(data[0], bytes) else b""
            matched_uids = [token.decode("ascii") for token in raw_uids.split() if token.isdigit()]
            total_count = len(matched_uids)
            summaries = self._fetch_summaries_batched(client, matched_uids)

        summaries.sort(
            key=lambda entry: (
                1 if entry["_sort_ts"] is not None else 0,
                entry["_sort_ts"] or _EPOCH_MIN_UTC,
                int(entry["uid"]),
            ),
            reverse=True,
        )
        for entry in summaries:
            entry.pop("_sort_ts", None)
        items = summaries[:limit]

        truncated = total_count > limit
        truncation_marker = (
            f"[TRUNCATED: showing {len(items)} of {total_count} matching messages]"
            if truncated
            else None
        )
        summary_lines: list[str] = []
        for item in items:
            flag_labels: list[str] = []
            if item["unread"]:
                flag_labels.append("unread")
            if item["starred"]:
                flag_labels.append("starred")
            flag_text = ",".join(flag_labels) if flag_labels else "read"
            line = (
                f"UID: {item['uid']} | Date: {item['date']} | Flags: {flag_text} | "
                f"From: {item['from']} | To: {item['to']}"
            )
            if item["cc"]:
                line += f" | Cc: {item['cc']}"
            line += f"\nSubject: {item['subject']}"
            if item["message_id"]:
                line += f"\nMessage-ID: {item['message_id']}"
            summary_lines.append(line)
        rendered = "\n\n".join(summary_lines) if summary_lines else "(no matching messages)"
        if truncation_marker is not None:
            rendered = f"{rendered}\n\n{truncation_marker}"
        wrapped_block = wrap_untrusted_content(
            rendered,
            kind="SEARCH_SUMMARIES",
            metadata={"folder": folder},
        )
        return {
            "folder": folder,
            "total_matches": total_count,
            "returned_count": len(items),
            "truncated": truncated,
            "truncation_marker": truncation_marker,
            "messages": items,
            "untrusted_content": wrapped_block,
        }

    def get_message(
        self, uid: str, folder: str = "INBOX", max_chars: int = 20_000
    ) -> dict[str, Any]:
        _require_uid(uid)
        _safe_folder(folder)
        _require_range("max_chars", max_chars, 500, 100_000)
        with self.connection() as client:
            self._select(client, folder)
            message, flags = self._fetch_message_and_flags(client, uid)
        return self._format_message_record(
            message=message,
            flags=flags,
            uid=uid,
            folder=folder,
            max_chars=max_chars,
            kind="EMAIL_MESSAGE",
        )

    def get_thread(
        self,
        uid: str,
        folder: str = "INBOX",
        max_messages: int = 25,
        max_chars_per_message: int = 10_000,
        max_total_chars: int = 50_000,
    ) -> dict[str, Any]:
        _require_uid(uid)
        _safe_folder(folder)
        _require_range("max_messages", max_messages, 1, 50)
        _require_range("max_chars_per_message", max_chars_per_message, 500, 100_000)
        _require_range("max_total_chars", max_total_chars, 1_000, 200_000)

        with self.connection() as client:
            self._select(client, folder)
            seed_msg, seed_flags = self._fetch_message_and_flags(client, uid)

            thread_ids = self._collect_thread_ids(seed_msg)
            discovered: list[tuple[str, str, Message, frozenset[str]]] = [
                (folder, uid, seed_msg, seed_flags)
            ]

            if thread_ids:
                search_folders = [folder]
                available = set(self._try_list_folders(client))
                for extra in ("INBOX", "Sent"):
                    if extra != folder and extra in available:
                        search_folders.append(extra)

                thread_id_set = set(thread_ids)
                fetched_count = 1
                seen_locations: set[tuple[str, str]] = {(folder, uid)}

                for target_folder in search_folders:
                    if fetched_count >= MAX_THREAD_CANDIDATE_FETCHES:
                        break
                    self._select(client, target_folder)
                    candidate_uids = self._search_thread_uids(client, thread_ids)
                    for cand_uid in candidate_uids:
                        if fetched_count >= MAX_THREAD_CANDIDATE_FETCHES:
                            break
                        loc = (target_folder, cand_uid)
                        if loc in seen_locations:
                            continue
                        seen_locations.add(loc)
                        cand_msg, cand_flags = self._fetch_message_and_flags(client, cand_uid)
                        fetched_count += 1
                        cand_ids = set(self._collect_thread_ids(cand_msg))
                        if cand_ids & thread_id_set:
                            discovered.append((target_folder, cand_uid, cand_msg, cand_flags))

        deduplicated: list[tuple[int, str, str, Message, frozenset[str]]] = []
        seen_keys: set[str | tuple[str, str]] = set()
        for index, (msg_folder, msg_uid, msg, msg_flags) in enumerate(discovered):
            mid = _threadable_message_id(msg)
            dedup_key: str | tuple[str, str] = mid if mid else (msg_folder, msg_uid)
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)
            deduplicated.append((index, msg_folder, msg_uid, msg, msg_flags))

        deduplicated.sort(
            key=lambda entry: (
                *_parse_message_sort_date(_clean_header(_header_text(entry[3], "Date"))),
                entry[0],
            )
        )

        total_found = len(deduplicated)
        selected_entries = deduplicated[:max_messages]
        remaining_total = max_total_chars
        rendered_messages: list[dict[str, Any]] = []
        any_body_truncated = False

        for _idx, msg_folder, msg_uid, msg, msg_flags in selected_entries:
            if remaining_total <= 0:
                break
            per_msg_cap = min(max_chars_per_message, remaining_total)
            record = self._format_message_record(
                message=msg,
                flags=msg_flags,
                uid=msg_uid,
                folder=msg_folder,
                max_chars=per_msg_cap,
                kind="THREAD_MESSAGE",
            )
            consumed = min(record["original_chars"], per_msg_cap)
            remaining_total -= consumed
            if record["truncated"]:
                any_body_truncated = True
            rendered_messages.append(record)

        count_truncated = len(rendered_messages) < total_found
        truncated = count_truncated or any_body_truncated
        if count_truncated:
            truncation_marker: str | None = (
                f"[TRUNCATED: showing {len(rendered_messages)} of {total_found} messages in thread]"
            )
        elif any_body_truncated:
            truncation_marker = (
                "[TRUNCATED: one or more thread message bodies exceeded character limit]"
            )
        else:
            truncation_marker = None

        return {
            "uid": uid,
            "folder": folder,
            "total_messages": total_found,
            "returned_count": len(rendered_messages),
            "truncated": truncated,
            "truncation_marker": truncation_marker,
            "messages": rendered_messages,
        }

    def list_attachments(self, uid: str, folder: str = "INBOX") -> dict[str, Any]:
        _require_uid(uid)
        _safe_folder(folder)
        with self.connection() as client:
            self._select(client, folder)
            message, _flags = self._fetch_message_and_flags(client, uid)
        items = self._attachment_metadata(message)
        if items:
            summary_text = "\n".join(
                f"[{item['attachment_index']}] {item['filename']} "
                f"({item['content_type']}, {item['size_bytes']} bytes, "
                f"text_extractable={item['text_extractable']}, "
                f"pdf_exportable={item['pdf_exportable']})"
                for item in items
            )
        else:
            summary_text = "(no attachments)"
        wrapped = wrap_untrusted_content(
            summary_text,
            kind="ATTACHMENT_LIST",
            metadata={"uid": uid, "folder": folder},
        )
        return {
            "uid": uid,
            "folder": folder,
            "attachment_count": len(items),
            "attachments": items,
            "untrusted_content": wrapped,
        }

    def get_attachment_text(
        self,
        uid: str,
        folder: str = "INBOX",
        attachment_index: int = 0,
        max_chars: int = 20_000,
        max_pages: int = 50,
    ) -> dict[str, Any]:
        _require_uid(uid)
        _safe_folder(folder)
        _require_range("attachment_index", attachment_index, 0, 99)
        _require_range("max_chars", max_chars, 500, 100_000)
        _require_range("max_pages", max_pages, 1, 50)
        with self.connection() as client:
            self._select(client, folder)
            message, _flags = self._fetch_message_and_flags(client, uid)
        parts = self._attachment_parts(message)
        if attachment_index >= len(parts):
            raise BridgeError("Attachment index not found")
        part = parts[attachment_index]
        payload = part.get_payload(decode=True)
        if not isinstance(payload, bytes):
            raise BridgeError("Attachment has no readable payload")
        if len(payload) > self.settings.max_received_attachment_bytes:
            raise BridgeError("Received attachment exceeds extraction size limit")
        content_type = part.get_content_type()
        extracted = self.received_attachment_extractor.extract(
            data=payload,
            content_type=content_type,
            charset=part.get_content_charset(),
            max_chars=max(max_chars * 2, 200_000),
            max_pages=max_pages,
        )
        sanitized = strip_untrusted_text(extracted["text"])
        bounded_text, char_truncated, orig_chars = truncate_text(sanitized, max_chars)
        pages_read = extracted.get("pages_read")
        total_pages = extracted.get("total_pages")
        page_truncated = (
            isinstance(pages_read, int)
            and isinstance(total_pages, int)
            and pages_read < total_pages
        )
        if page_truncated:
            page_marker = f"[TRUNCATED: read {pages_read} of {total_pages} PDF pages]"
            bounded_text = f"{bounded_text}\n\n{page_marker}" if bounded_text else page_marker
        truncated = char_truncated or page_truncated or bool(extracted.get("truncated"))
        filename = _clean_filename(part.get_filename())
        sha256_hex = hashlib.sha256(payload).hexdigest()
        wrapped = wrap_untrusted_content(
            bounded_text,
            kind="ATTACHMENT_TEXT",
            metadata={
                "filename": filename,
                "content_type": content_type,
                "sha256": sha256_hex,
            },
        )
        return {
            "uid": uid,
            "folder": folder,
            "attachment_index": attachment_index,
            "filename": filename,
            "content_type": content_type,
            "size_bytes": len(payload),
            "sha256": sha256_hex,
            "pages_read": pages_read,
            "total_pages": total_pages,
            "truncated": truncated,
            "original_chars": orig_chars,
            "content": wrapped,
        }

    def save_attachment(
        self,
        uid: str,
        folder: str = "INBOX",
        attachment_index: int = 0,
        max_bytes: int | None = None,
    ) -> dict[str, Any]:
        """Verify and write one received PDF attachment to the fixed private quarantine folder."""
        _require_uid(uid)
        _safe_folder(folder)
        _require_range("attachment_index", attachment_index, 0, 99)
        configured_cap = self.settings.max_received_attachment_bytes
        if max_bytes is not None:
            _require_range("max_bytes", max_bytes, 1, configured_cap)
        effective_cap = configured_cap if max_bytes is None else max_bytes

        with self.connection() as client:
            self._select(client, folder)
            message, _flags = self._fetch_message_and_flags(client, uid)

        parts = self._attachment_parts(message)
        if attachment_index >= len(parts):
            raise BridgeError("Attachment index not found", code="ATTACHMENT_NOT_FOUND")
        part = parts[attachment_index]
        raw_filename = _clean_filename(part.get_filename())[:180]
        content_type = part.get_content_type()
        if not is_pdf_attachment(content_type, raw_filename):
            raise BridgeError(
                "save_attachment exports PDF attachments only",
                code="ATTACHMENT_TYPE_FORBIDDEN",
            )
        payload = part.get_payload(decode=True)
        if not isinstance(payload, bytes) or not payload:
            raise BridgeError("Attachment has no readable payload", code="ATTACHMENT_EMPTY")
        if len(payload) > effective_cap:
            raise BridgeError(
                "Received PDF attachment exceeds export size limit",
                code="ATTACHMENT_TOO_LARGE",
            )

        pdf_info = validate_pdf_bytes(payload)
        stem = _quarantine_stem(raw_filename, default=f"attachment_{uid}_{attachment_index}")
        destination, quarantine_filename, sha256_hex = _write_quarantine_pdf(
            self.settings.quarantine_dir,
            stem,
            payload,
        )
        wrapped = wrap_untrusted_content(
            f"Original filename: {raw_filename}",
            kind="QUARANTINED_ATTACHMENT",
            metadata={"uid": uid, "folder": folder, "sha256": sha256_hex},
        )
        return {
            "saved": True,
            "uid": uid,
            "folder": folder,
            "attachment_index": attachment_index,
            "original_filename": raw_filename,
            "quarantine_filename": quarantine_filename,
            "saved_path": str(destination),
            "content_type": "application/pdf",
            "size_bytes": len(payload),
            "sha256": sha256_hex,
            "encrypted": pdf_info["encrypted"],
            "page_count": pdf_info["page_count"],
            "untrusted_content": wrapped,
        }

    def save_message_pdf(
        self,
        uid: str,
        folder: str = "INBOX",
        max_chars: int = 50_000,
        max_pages: int = MAX_RENDERED_PDF_PAGES,
    ) -> dict[str, Any]:
        """Render one sanitized email into an inert PDF receipt in the fixed quarantine folder."""
        _require_uid(uid)
        _safe_folder(folder)
        _require_range("max_chars", max_chars, 500, 100_000)
        _require_range("max_pages", max_pages, 1, MAX_RENDERED_PDF_PAGES)

        with self.connection() as client:
            self._select(client, folder)
            message, _flags = self._fetch_message_and_flags(client, uid)

        from_hdr = _clean_header(_header_text(message, "From"))
        to_hdr = _clean_header(_header_text(message, "To"))
        cc_hdr = _clean_header(_header_text(message, "Cc"))
        reply_to_hdr = _clean_header(_header_text(message, "Reply-To"))
        subject_hdr = _clean_header(_header_text(message, "Subject"))
        date_hdr = _clean_header(_header_text(message, "Date"))
        message_id = _threadable_message_id(message)
        auth = parse_authentication_results(message)

        body = self._body_as_text(message)
        bounded_body, char_truncated, orig_chars = truncate_text(body, max_chars)
        pdf_bytes, page_count, page_truncated = render_email_receipt_pdf(
            uid=uid,
            folder=folder,
            subject=subject_hdr,
            from_address=from_hdr,
            to_address=to_hdr,
            cc_address=cc_hdr,
            reply_to_address=reply_to_hdr,
            date=date_hdr,
            message_id=message_id,
            authentication=auth,
            body_text=bounded_body,
            max_pages=max_pages,
        )
        if len(pdf_bytes) > self.settings.max_received_attachment_bytes:
            raise BridgeError(
                "Rendered message PDF exceeds export size limit",
                code="ATTACHMENT_TOO_LARGE",
            )

        subject_stem = (
            _quarantine_stem(subject_hdr, default="receipt")[:48].rstrip("_-") or "receipt"
        )
        stem = f"message_{uid}_{subject_stem}"
        destination, quarantine_filename, sha256_hex = _write_quarantine_pdf(
            self.settings.quarantine_dir,
            stem,
            pdf_bytes,
        )
        wrapped = wrap_untrusted_content(
            f"From: {from_hdr}\nSubject: {subject_hdr}\nDate: {date_hdr}",
            kind="QUARANTINED_MESSAGE_PDF",
            metadata={"uid": uid, "folder": folder, "sha256": sha256_hex},
        )
        return {
            "saved": True,
            "uid": uid,
            "folder": folder,
            "quarantine_filename": quarantine_filename,
            "saved_path": str(destination),
            "content_type": "application/pdf",
            "size_bytes": len(pdf_bytes),
            "sha256": sha256_hex,
            "page_count": page_count,
            "truncated": char_truncated or page_truncated,
            "original_chars": orig_chars,
            "untrusted_content": wrapped,
        }

    def create_draft(
        self,
        *,
        from_address: str,
        to: tuple[str, ...],
        cc: tuple[str, ...] = (),
        bcc: tuple[str, ...] = (),
        subject: str,
        body_text: str,
        reply_to_uid: str | None = None,
        reply_to_folder: str | None = None,
        reply_to_message_id: str | None = None,
        allow_unthreaded_reply: bool = False,
    ) -> dict[str, Any]:
        # Re-check at the write boundary: only an address configured at startup may appear in
        # the From header, whatever an earlier layer resolved.
        if from_address not in self.settings.sender_addresses:
            raise BridgeError("Sender address is not configured for this account")
        if not to:
            raise BridgeError("At least one To recipient is required")
        if len(to) + len(cc) + len(bcc) > 25:
            raise BridgeError("A draft may contain at most 25 recipients")
        for address in (*to, *cc, *bcc):
            validate_address(address, error=BridgeError)
        if "\r" in subject or "\n" in subject or len(subject) > MAX_SUBJECT_CHARS:
            raise BridgeError("Subject contains a line break or is too long")
        if not body_text or len(body_text) > self.settings.max_body_chars:
            raise BridgeError(
                f"body_text must contain 1 to {self.settings.max_body_chars} characters"
            )
        if (reply_to_uid is None) != (reply_to_message_id is None):
            raise BridgeError("Replying needs both reply_to_uid and reply_to_message_id")
        if reply_to_uid is not None and allow_unthreaded_reply is not True:
            # APPEND success confirms storage, never Proton's conversation membership.
            # Reject before connecting so a normal reply request creates no stray draft.
            raise BridgeError(
                "No draft was created. " + REPLY_THREADING_NOTICE + " Set "
                "allow_unthreaded_reply=true only after the user explicitly accepts a "
                "separate draft. Never silently retry without the reply target.",
                code="reply_threading_unsupported",
            )
        with self.connection() as client:
            references: tuple[str, ...] = ()
            if reply_to_uid is not None and reply_to_message_id is not None:
                references = self._verified_reply_references(
                    client, reply_to_uid, reply_to_folder or "INBOX", reply_to_message_id
                )
            message = self._draft_message(
                from_address=from_address,
                to=to,
                cc=cc,
                bcc=bcc,
                subject=subject,
                body_text=body_text,
                in_reply_to=reply_to_message_id,
                references=references,
            )
            message_id = make_msgid(domain="draft.proton-safe.invalid")
            message["Message-ID"] = message_id
            payload = message.as_bytes(policy=policy.SMTP)
            status, data = client.append("Drafts", "(\\Draft)", None, payload)
            if status != "OK":
                detail = data[0].decode(errors="replace") if data else "unknown error"
                raise BridgeError(f"Unable to append Proton draft: {detail}")
        result: dict[str, Any] = {
            "created": True,
            "message_id": message_id,
            "body_text": body_text,
            "bcc": list(bcc),
            "folder": "Drafts",
            "from": from_address,
            "to": list(to),
            "cc": list(cc),
            "bcc_count": len(bcc),
            "subject": subject,
            "sent": False,
        }
        if references:
            result["in_reply_to"] = reply_to_message_id
            result["references_count"] = len(references)
            result["reply_target"] = {"uid": reply_to_uid, "folder": reply_to_folder or "INBOX"}
            result["replied_to"] = dict(result["reply_target"])
            result["threading_verified"] = False
            result["threading_notice"] = REPLY_THREADING_NOTICE
        return result

    append_draft = create_draft

    def delete_draft(self, draft_message_id: str) -> dict[str, Any]:
        draft_message_id = validate_message_id(draft_message_id, error=BridgeError)
        with self.connection() as client:
            if "MOVE" not in {_capability_name(item) for item in client.capabilities}:
                raise BridgeError("Bridge must support targeted MOVE to delete drafts")
            status, _ = client.select("Drafts", readonly=False)
            if status != "OK":
                raise BridgeError("Cannot open Proton Drafts")
            uid = self._find_draft_uid(client, draft_message_id)
            if uid is None:
                raise BridgeError("Draft not found in Proton Drafts")
            status, _ = client.uid("MOVE", uid, "Trash")
            if status != "OK":
                raise BridgeError("Unable to move draft to Trash")
            if self._find_draft_uid(client, draft_message_id) is not None:
                raise BridgeError("Draft remained in Proton Drafts after move")
        return {
            "deleted": True,
            "moved_to": "Trash",
            "message_id": draft_message_id,
        }

    def move_message(self, uid: str, source_folder: str, target_folder: str) -> dict[str, Any]:
        _require_uid(uid)
        _safe_folder(source_folder)
        safe_target = _safe_folder(target_folder)
        if source_folder == target_folder:
            raise BridgeError("source_folder and target_folder must differ")
        with self.connection() as client:
            if "MOVE" not in {_capability_name(item) for item in client.capabilities}:
                raise BridgeError("Bridge must support MOVE to move messages")
            folders = self._list_folders_in_session(client)
            if target_folder not in folders:
                raise BridgeError(f"Target mailbox {target_folder!r} does not exist")
            self._select(client, source_folder, readonly=False)
            status, _ = client.uid("MOVE", uid, f'"{safe_target}"')
            if status != "OK":
                raise BridgeError("Unable to move message")
        return {
            "moved": True,
            "uid": uid,
            "source_folder": source_folder,
            "target_folder": target_folder,
        }

    def plan_bulk_move(
        self,
        *,
        target_folder: str,
        from_addresses: Sequence[str],
        source_folder: str = "INBOX",
        subject_contains_any: Sequence[str] | None = None,
        subject_excludes_any: Sequence[str] | None = None,
        since: str | None = None,
        before: str | None = None,
        include_starred: bool = False,
        unread_only: bool = False,
    ) -> dict[str, Any]:
        """Preview a sender-filtered bulk move via BODY.PEEK and issue a 15-minute plan_id."""
        _safe_folder(source_folder)
        _safe_folder(target_folder)
        from_filters = compile_from_filters(from_addresses)
        contains_terms = validate_subject_terms("subject_contains_any", subject_contains_any)
        excludes_terms = validate_subject_terms("subject_excludes_any", subject_excludes_any)
        since_date = parse_iso_date_bound("since", since)
        before_date = parse_iso_date_bound("before", before)
        if since_date is not None and before_date is not None and since_date >= before_date:
            raise BridgeError("since must be earlier than before", code="INVALID_FILTER")

        search_criteria: list[str] = []
        if unread_only:
            search_criteria.append("UNSEEN")
        search_criteria.extend(build_chained_from_search_criteria(from_filters, _safe_search_text))

        with self.connection() as client:
            if "MOVE" not in {_capability_name(item) for item in client.capabilities}:
                raise BridgeError(
                    "Bridge must support MOVE to plan or execute bulk moves",
                    code="MOVE_UNSUPPORTED",
                )
            folders = self._list_folders_in_session(client)
            validate_bulk_source_folder(source_folder, folders)
            validate_bulk_target_folder(target_folder, source_folder, folders)

            self._select(client, source_folder, readonly=True)
            uidvalidity = self._require_uidvalidity(client, source_folder)
            status, search_data = client.uid("SEARCH", *search_criteria)
            if status != "OK":
                raise BridgeError("Unable to search candidate messages")
            raw_uids = search_data[0] if search_data and isinstance(search_data[0], bytes) else b""
            candidate_uids = [
                token.decode("ascii") for token in raw_uids.split() if token.isdigit()
            ]
            fetched = self._fetch_header_records_batched(
                client,
                candidate_uids,
                "(UID FLAGS INTERNALDATE BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)])",
            )

        matched: list[dict[str, Any]] = []
        starred_skipped = 0

        for uid_str, meta_str, header_msg in fetched:
            flags = _parse_imap_flags(meta_str)
            is_unread = "\\seen" not in flags
            if unread_only and not is_unread:
                continue

            try:
                raw_froms = [str(val) for val in (header_msg.get_all("From") or [])]
            except (IndexError, ValueError, TypeError):
                raw_froms = []
            parsed_addrs = extract_parsed_from_addresses(raw_froms)
            matched_senders = [
                addr
                for addr in parsed_addrs
                if any(flt.matches_address(addr) for flt in from_filters)
            ]
            if not matched_senders:
                continue

            subject_clean = _clean_header(_header_text(header_msg, "Subject"))
            subject_folded = subject_clean.casefold()
            if contains_terms and not any(term in subject_folded for term in contains_terms):
                continue
            if excludes_terms and any(term in subject_folded for term in excludes_terms):
                continue

            raw_date_str = _header_text(header_msg, "Date")
            header_dt = parse_rfc5322_date_utc(raw_date_str)
            if since_date is not None and (header_dt is None or header_dt.date() < since_date):
                continue
            if before_date is not None and (header_dt is None or header_dt.date() >= before_date):
                continue

            is_starred = "\\flagged" in flags
            if is_starred and not include_starred:
                starred_skipped += 1
                continue

            sort_ts = header_dt or parse_internaldate_utc(meta_str)
            matched.append(
                {
                    "uid": uid_str,
                    "date": _clean_header(raw_date_str),
                    "from": _clean_header(_header_text(header_msg, "From")),
                    "subject": subject_clean,
                    "sender": matched_senders[0],
                    "header_dt": header_dt,
                    "sort_ts": sort_ts,
                }
            )

        # Sort oldest first so >1,000 matches plan the oldest 1,000.
        matched.sort(
            key=lambda entry: (
                0 if entry["sort_ts"] is not None else 1,
                entry["sort_ts"] or _EPOCH_MAX_UTC,
                int(entry["uid"]),
            )
        )
        total_matches = len(matched)
        planned = matched[:MAX_PLAN_MATCHES]
        planned_count = len(planned)
        remaining_count = total_matches - planned_count

        sender_tally: dict[str, int] = {}
        for item in planned:
            sender_key = item["sender"]
            sender_tally[sender_key] = sender_tally.get(sender_key, 0) + 1
        counts_per_sender = dict(sorted(sender_tally.items(), key=lambda pair: (-pair[1], pair[0])))

        dated_timestamps = [
            item["sort_ts"] for item in planned if isinstance(item["sort_ts"], datetime.datetime)
        ]
        if dated_timestamps:
            oldest_iso = min(dated_timestamps).isoformat().replace("+00:00", "Z")
            newest_iso = max(dated_timestamps).isoformat().replace("+00:00", "Z")
            date_range: dict[str, str | None] = {"oldest": oldest_iso, "newest": newest_iso}
        else:
            date_range = {"oldest": None, "newest": None}

        sample_candidates = [
            {
                "uid": item["uid"],
                "date": item["date"],
                "from": item["from"],
                "subject": item["subject"],
            }
            for item in planned
        ]
        samples = evenly_spaced_samples(sample_candidates, MAX_PLAN_SAMPLES)

        plan_id: str | None = None
        expires_at: str | None = None
        if planned_count > 0:
            plan = self.bulk_plan_store.create(
                source_folder=source_folder,
                target_folder=target_folder,
                uidvalidity=uidvalidity,
                uids=[item["uid"] for item in planned],
                include_starred=include_starred,
            )
            plan_id = plan.plan_id
            expires_at = plan.expires_at_utc

        preview_lines: list[str] = [
            f"Source: {source_folder} to Target: {target_folder}",
            (
                f"Total matches: {total_matches} | Planned oldest: {planned_count} | "
                f"Remaining after batch: {remaining_count} | Starred skipped: {starred_skipped}"
            ),
        ]
        if counts_per_sender:
            sender_summary = ", ".join(f"{addr} ({cnt})" for addr, cnt in counts_per_sender.items())
            preview_lines.append(f"Counts per sender: {sender_summary}")
        if samples:
            preview_lines.append("")
            preview_lines.append(f"Sample messages ({len(samples)}):")
            for sample in samples:
                preview_lines.append(
                    f"UID: {sample['uid']} | Date: {sample['date']} | "
                    f"From: {sample['from']} | Subject: {sample['subject']}"
                )

        wrapped_preview = wrap_untrusted_content(
            "\n".join(preview_lines),
            kind="BULK_MOVE_PLAN",
            metadata={"source_folder": source_folder, "target_folder": target_folder},
        )
        return {
            "plan_id": plan_id,
            "expires_at": expires_at,
            "source_folder": source_folder,
            "target_folder": target_folder,
            "uidvalidity": uidvalidity,
            "total_matches": total_matches,
            "planned_count": planned_count,
            "remaining_count": remaining_count,
            "starred_skipped": starred_skipped,
            "counts_per_sender": counts_per_sender,
            "date_range": date_range,
            "sample_count": len(samples),
            "samples": samples,
            "untrusted_content": wrapped_preview,
        }

    def execute_bulk_move(self, *, plan_id: str, expected_count: int) -> dict[str, Any]:
        """Execute a single-use bulk move plan in UID MOVE batches of 100 and write undo log."""
        _require_range("expected_count", expected_count, 1, MAX_PLAN_MATCHES)
        plan = self.bulk_plan_store.consume_for_execution(plan_id, expected_count)
        safe_target = _safe_folder(plan.target_folder)

        moved_message_ids: list[str | None] = []
        moved = 0
        skipped_missing = 0
        skipped_starred = 0
        failed_batch_count = 0
        not_attempted = 0
        batch_error: str | None = None

        with self.connection() as client:
            if "MOVE" not in {_capability_name(item) for item in client.capabilities}:
                raise BridgeError(
                    "Bridge must support MOVE to execute bulk moves",
                    code="MOVE_UNSUPPORTED",
                )
            folders = self._list_folders_in_session(client)
            if plan.target_folder not in folders:
                raise BridgeError(
                    f"Target mailbox {plan.target_folder!r} does not exist",
                    code="MAILBOX_NOT_FOUND",
                )
            self._select(client, plan.source_folder, readonly=False)
            current_uidvalidity = self._require_uidvalidity(client, plan.source_folder)
            if current_uidvalidity != plan.uidvalidity:
                raise BridgeError(
                    "Mailbox UIDVALIDITY changed since plan_bulk_move; create a new plan",
                    code="UIDVALIDITY_CHANGED",
                )

            fetched = self._fetch_header_records_batched(
                client,
                plan.uids,
                "(UID FLAGS BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)])",
            )
            live_by_uid: dict[str, tuple[frozenset[str], str | None]] = {}
            for uid_str, meta_str, header_msg in fetched:
                flags = _parse_imap_flags(meta_str)
                valid_mid = _threadable_message_id(header_msg) or None
                live_by_uid[uid_str] = (flags, valid_mid)

            eligible: list[tuple[str, str | None]] = []
            for uid_str in plan.uids:
                live = live_by_uid.get(uid_str)
                if live is None:
                    skipped_missing += 1
                    continue
                flags, valid_mid = live
                if "\\flagged" in flags and not plan.include_starred:
                    skipped_starred += 1
                    continue
                eligible.append((uid_str, valid_mid))

            for offset in range(0, len(eligible), MOVE_BATCH_SIZE):
                batch = eligible[offset : offset + MOVE_BATCH_SIZE]
                uid_set = ",".join(uid_str for uid_str, _mid in batch)
                try:
                    status, _ = client.uid("MOVE", uid_set, f'"{safe_target}"')
                except (_IMAP_ERROR, _IMAP_ABORT, OSError):
                    status = "NO"
                if status != "OK":
                    failed_batch_count = len(batch)
                    batch_error = "UID MOVE batch failed; stopped without automatic retry"
                    break
                moved += len(batch)
                moved_message_ids.extend(mid for _uid_str, mid in batch)

            not_attempted = len(eligible) - moved - failed_batch_count

        skipped = skipped_missing + skipped_starred
        batch_id, recorded_at = BulkUndoLog(self.settings.bulk_undo_log_path).record(
            source_folder=plan.source_folder,
            target_folder=plan.target_folder,
            message_ids=moved_message_ids,
        )
        result: dict[str, Any] = {
            "completed": batch_error is None,
            "batch_id": batch_id,
            "recorded_at": recorded_at,
            "source_folder": plan.source_folder,
            "target_folder": plan.target_folder,
            "planned_count": len(plan.uids),
            "moved": moved,
            "skipped": skipped,
            "skipped_missing": skipped_missing,
            "skipped_starred": skipped_starred,
            "failed_batch_count": failed_batch_count,
            "not_attempted": not_attempted,
        }
        if batch_error is not None:
            result["error"] = batch_error
        return result

    def undo_bulk_move(self, batch_id: str) -> dict[str, Any]:
        """Restore messages from a recorded bulk move batch back to their original source folder."""
        record = BulkUndoLog(self.settings.bulk_undo_log_path).load(batch_id)
        source_folder = str(record.get("source_folder", ""))
        target_folder = str(record.get("target_folder", ""))
        raw_ids = record.get("message_ids")
        if not source_folder or not target_folder or not isinstance(raw_ids, list):
            raise BridgeError("Bulk move undo record is malformed", code="UNDO_LOG_INVALID")
        safe_source = _safe_folder(source_folder)
        _safe_folder(target_folder)

        skipped_missing_message_id = 0
        wanted_ids: list[str] = []
        id_occurrences: dict[str, int] = {}
        for item in raw_ids:
            if item is None or item == "":
                skipped_missing_message_id += 1
                continue
            validated = validate_message_id(str(item), error=BridgeError)
            wanted_ids.append(validated)
            id_occurrences[validated] = id_occurrences.get(validated, 0) + 1

        not_found_ids: list[str] = []
        ambiguous_ids: list[str] = []
        restored = 0
        failed_batch_count = 0
        not_attempted = 0
        batch_error: str | None = None

        with self.connection() as client:
            if "MOVE" not in {_capability_name(item) for item in client.capabilities}:
                raise BridgeError(
                    "Bridge must support MOVE to undo bulk moves",
                    code="MOVE_UNSUPPORTED",
                )
            folders = self._list_folders_in_session(client)
            if target_folder not in folders:
                raise BridgeError(
                    f"Mailbox {target_folder!r} does not exist",
                    code="MAILBOX_NOT_FOUND",
                )
            if source_folder not in folders:
                raise BridgeError(
                    f"Mailbox {source_folder!r} does not exist",
                    code="MAILBOX_NOT_FOUND",
                )

            self._select(client, target_folder, readonly=False)
            uids_by_mid = self._locate_exact_message_ids(client, set(wanted_ids))

            restore_uids: list[str] = []
            handled_ids: set[str] = set()
            for mid in wanted_ids:
                if mid in handled_ids:
                    continue
                handled_ids.add(mid)
                matching_uids = uids_by_mid.get(mid, [])
                if not matching_uids:
                    not_found_ids.append(mid)
                elif len(matching_uids) > 1 or id_occurrences[mid] > 1:
                    ambiguous_ids.append(mid)
                else:
                    restore_uids.append(matching_uids[0])

            for offset in range(0, len(restore_uids), MOVE_BATCH_SIZE):
                batch = restore_uids[offset : offset + MOVE_BATCH_SIZE]
                uid_set = ",".join(batch)
                try:
                    status, _ = client.uid("MOVE", uid_set, f'"{safe_source}"')
                except (_IMAP_ERROR, _IMAP_ABORT, OSError):
                    status = "NO"
                if status != "OK":
                    failed_batch_count = len(batch)
                    batch_error = "UID MOVE restore batch failed; stopped without automatic retry"
                    break
                restored += len(batch)

            not_attempted = len(restore_uids) - restored - failed_batch_count

        result: dict[str, Any] = {
            "completed": batch_error is None,
            "batch_id": batch_id,
            "source_folder": source_folder,
            "target_folder": target_folder,
            "restored": restored,
            "not_found_count": len(not_found_ids),
            "not_found_message_ids": not_found_ids,
            "skipped_missing_message_id": skipped_missing_message_id,
            "skipped_ambiguous_count": len(ambiguous_ids),
            "skipped_ambiguous_message_ids": ambiguous_ids,
            "failed_batch_count": failed_batch_count,
            "not_attempted": not_attempted,
        }
        if batch_error is not None:
            result["error"] = batch_error
        return result

    def get_unsubscribe_info(self, uid: str, folder: str = "INBOX") -> dict[str, Any]:
        """Read List-Unsubscribe, List-Unsubscribe-Post, and auth headers via BODY.PEEK."""
        _require_uid(uid)
        _safe_folder(folder)
        with self.connection() as client:
            self._select(client, folder, readonly=True)
            status, data = client.uid(
                "FETCH",
                uid,
                "(BODY.PEEK[HEADER.FIELDS (FROM SUBJECT LIST-UNSUBSCRIBE "
                "LIST-UNSUBSCRIBE-POST AUTHENTICATION-RESULTS)])",
            )
            if status != "OK":
                raise BridgeError("Unable to read message headers")
            raw = self._extract_fetch_bytes(data)
            if raw is None:
                raise BridgeError("Message not found")

        header_msg = BytesParser(policy=policy.compat32).parsebytes(raw, headersonly=True)
        raw_unsub = [str(val) for val in (header_msg.get_all("List-Unsubscribe") or [])]
        raw_post = [str(val) for val in (header_msg.get_all("List-Unsubscribe-Post") or [])]
        parsed = parse_unsubscribe_headers(raw_unsub, raw_post)
        auth = parse_authentication_results(header_msg)

        from_hdr = _clean_header(_header_text(header_msg, "From"))
        subject_hdr = _clean_header(_header_text(header_msg, "Subject"))
        lines = [
            f"From: {from_hdr}",
            f"Subject: {subject_hdr}",
            f"List-Unsubscribe-Post: {parsed['list_unsubscribe_post'] or '(absent)'}",
        ]
        for url in parsed["https_urls"]:
            lines.append(f"HTTPS-Unsubscribe-URL: {url}")
        for url in parsed["http_urls"]:
            lines.append(f"HTTP-Unsubscribe-URL: {url}")
        for uri in parsed["mailto_uris"]:
            lines.append(f"Mailto-Unsubscribe-URI: {uri}")
        if not (parsed["https_urls"] or parsed["http_urls"] or parsed["mailto_uris"]):
            lines.append("Unsubscribe-Targets: (none)")

        wrapped = wrap_untrusted_content(
            "\n".join(lines),
            kind="UNSUBSCRIBE_INFO",
            metadata={"uid": uid, "folder": folder, **auth},
        )
        return {
            "uid": uid,
            "folder": folder,
            "has_list_unsubscribe": bool(
                parsed["https_urls"] or parsed["http_urls"] or parsed["mailto_uris"]
            ),
            "one_click_supported": parsed["one_click_supported"],
            "list_unsubscribe_post_one_click": parsed["list_unsubscribe_post_one_click"],
            "url_counts": {
                "https": len(parsed["https_urls"]),
                "http": len(parsed["http_urls"]),
                "mailto": len(parsed["mailto_uris"]),
                "ignored_schemes": parsed["ignored_schemes"],
            },
            "authentication": {
                "spf": auth.get("spf"),
                "dkim": auth.get("dkim"),
                "dmarc": auth.get("dmarc"),
            },
            "untrusted_content": wrapped,
        }

    def set_flags(
        self,
        uid: str,
        folder: str = "INBOX",
        *,
        read: bool | None = None,
        starred: bool | None = None,
    ) -> dict[str, Any]:
        _require_uid(uid)
        _safe_folder(folder)
        if read is None and starred is None:
            raise BridgeError("Supply at least one of read or starred")
        if read is not None and not isinstance(read, bool):
            raise BridgeError("read must be a boolean")
        if starred is not None and not isinstance(starred, bool):
            raise BridgeError("starred must be a boolean")

        add_flags: list[str] = []
        remove_flags: list[str] = []
        if read is True:
            add_flags.append("\\Seen")
        elif read is False:
            remove_flags.append("\\Seen")
        if starred is True:
            add_flags.append("\\Flagged")
        elif starred is False:
            remove_flags.append("\\Flagged")

        with self.connection() as client:
            self._select(client, folder, readonly=False)
            if add_flags:
                status, _ = client.uid("STORE", uid, "+FLAGS", f"({' '.join(add_flags)})")
                if status != "OK":
                    raise BridgeError("Unable to update message flags")
            if remove_flags:
                status, _ = client.uid("STORE", uid, "-FLAGS", f"({' '.join(remove_flags)})")
                if status != "OK":
                    raise BridgeError("Unable to update message flags")
        return {
            "updated": True,
            "uid": uid,
            "folder": folder,
            "read": read,
            "starred": starred,
        }

    def apply_label(self, uid: str, label: str, folder: str = "INBOX") -> dict[str, Any]:
        _require_uid(uid)
        _safe_folder(folder)
        if not label or not label.strip() or "\r" in label or "\n" in label:
            raise BridgeError("Invalid label name")
        target_label = label if label.startswith("Labels/") else f"Labels/{label}"
        if not target_label.removeprefix("Labels/").strip():
            raise BridgeError("Invalid label name")
        safe_label = _safe_folder(target_label)

        with self.connection() as client:
            folders = self._list_folders_in_session(client)
            if target_label not in folders:
                raise BridgeError(f"Label mailbox {target_label!r} does not exist")
            self._select(client, folder, readonly=True)
            status, _ = client.uid("COPY", uid, f'"{safe_label}"')
            if status != "OK":
                raise BridgeError("Unable to apply label")
        return {
            "labeled": True,
            "uid": uid,
            "folder": folder,
            "label_mailbox": target_label,
        }

    @classmethod
    def _find_draft_uid(cls, client: imaplib.IMAP4, message_id: str) -> str | None:
        status, data = client.uid("SEARCH", "HEADER", "Message-ID", _safe_search_text(message_id))
        if status != "OK" or not data or not isinstance(data[0], bytes):
            raise BridgeError("Cannot locate the draft in Proton Drafts")
        uids = data[0].split()
        if not uids:
            return None
        if len(uids) != 1 or not re.fullmatch(rb"[1-9][0-9]{0,9}", uids[0]):
            raise BridgeError("Ambiguous draft identifier in Proton Drafts")
        uid = uids[0].decode("ascii")
        status, fetch_data = client.uid("FETCH", uid, "(BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)])")
        raw = cls._extract_fetch_bytes(fetch_data)
        if status != "OK" or raw is None:
            raise BridgeError("Cannot verify the draft identity")
        header = BytesParser(policy=policy.default).parsebytes(raw)
        if (
            len(header.get_all("Message-ID", [])) != 1
            or _header_text(header, "Message-ID") != message_id
        ):
            raise BridgeError("The draft identifier no longer matches")
        return uid

    def _format_message_record(
        self,
        *,
        message: Message,
        flags: frozenset[str],
        uid: str,
        folder: str,
        max_chars: int,
        kind: str,
    ) -> dict[str, Any]:
        body = self._body_as_text(message)
        bounded_body, truncated, orig_chars = truncate_text(body, max_chars)
        rendered_text, from_hdr, subject_hdr = _render_message_envelope_and_body(
            message, bounded_body
        )
        auth = parse_authentication_results(message)
        wrapped_block = wrap_untrusted_content(
            rendered_text,
            kind=kind,
            metadata={
                "uid": uid,
                "folder": folder,
                "from": from_hdr,
                "subject": subject_hdr,
                **auth,
            },
        )
        in_reply_to_ids = parse_message_ids(_header_text(message, "In-Reply-To"))
        return {
            "uid": uid,
            "folder": folder,
            "date": _clean_header(_header_text(message, "Date"))[:128],
            "message_id": _threadable_message_id(message),
            "in_reply_to": in_reply_to_ids[0] if in_reply_to_ids else "",
            "references": list(parse_message_ids(_header_text(message, "References"))),
            "unread": "\\seen" not in flags,
            "starred": "\\flagged" in flags,
            "authentication": auth,
            "truncated": truncated,
            "original_chars": orig_chars,
            "attachments": self._attachment_metadata(message),
            "content": wrapped_block,
        }

    @staticmethod
    def _collect_thread_ids(message: Message) -> tuple[str, ...]:
        seen: set[str] = set()
        ordered: list[str] = []
        own_id = _threadable_message_id(message)
        candidates = (
            *((own_id,) if own_id else ()),
            *parse_message_ids(_header_text(message, "In-Reply-To")),
            *parse_message_ids(_header_text(message, "References")),
        )
        for mid in candidates:
            if mid not in seen:
                seen.add(mid)
                ordered.append(mid)
                if len(ordered) >= MAX_THREAD_SEARCH_IDS:
                    break
        return tuple(ordered)

    @staticmethod
    def _search_thread_uids(client: imaplib.IMAP4, thread_ids: tuple[str, ...]) -> list[str]:
        found: list[str] = []
        seen: set[str] = set()
        for mid in thread_ids:
            quoted = _safe_search_text(mid)
            for header_name in ("Message-ID", "References"):
                status, data = client.uid("SEARCH", "HEADER", header_name, quoted)
                if status != "OK" or not data or not isinstance(data[0], bytes):
                    continue
                for raw_uid in data[0].split():
                    uid_str = raw_uid.decode("ascii", errors="ignore")
                    if uid_str.isdigit() and uid_str not in seen:
                        seen.add(uid_str)
                        found.append(uid_str)
        return found

    @staticmethod
    def _list_folders_in_session(client: imaplib.IMAP4) -> list[str]:
        status, data = client.list()
        if status != "OK":
            raise BridgeError("Unable to list mailboxes")
        folders: list[str] = []
        for raw in data:
            if not isinstance(raw, bytes):
                continue
            decoded = raw.decode(errors="replace")
            match = _LIST_ENTRY_RE.search(decoded)
            if not match:
                continue
            folder = (match.group(1) or match.group(2)).replace('\\"', '"').replace("\\\\", "\\")
            sanitized = strip_untrusted_text(folder).replace("\n", "").strip()
            if sanitized:
                folders.append(sanitized)
        return folders

    @classmethod
    def _try_list_folders(cls, client: imaplib.IMAP4) -> list[str]:
        list_fn = getattr(client, "list", None)
        if not callable(list_fn):
            return []
        try:
            return cls._list_folders_in_session(client)
        except BridgeError:
            return []

    @staticmethod
    def _draft_message(
        *,
        from_address: str,
        to: tuple[str, ...],
        cc: tuple[str, ...],
        bcc: tuple[str, ...],
        subject: str,
        body_text: str,
        in_reply_to: str | None,
        references: tuple[str, ...],
    ) -> EmailMessage:
        """Build the exact draft message that will be appended, and nothing more."""
        message = EmailMessage(policy=policy.SMTP)
        message["From"] = from_address
        message["To"] = ", ".join(to)
        if cc:
            message["Cc"] = ", ".join(cc)
        # Bcc is retained in Drafts so Proton can populate it when the user opens the draft.
        # This server has no SMTP code and never transmits messages.
        if bcc:
            message["Bcc"] = ", ".join(bcc)
        message["Subject"] = subject
        if in_reply_to is not None and references:
            message["In-Reply-To"] = in_reply_to
            message["References"] = " ".join(references)
        message.set_content(body_text)
        message.add_alternative(_body_as_html(body_text), subtype="html")
        return message

    def _verified_reply_references(
        self, client: imaplib.IMAP4, uid: str, folder: str, message_id: str
    ) -> tuple[str, ...]:
        """Re-read the parent's headers and bind the thread to the message read earlier."""
        _require_uid(uid)
        self._select(client, folder)
        status, data = client.uid(
            "FETCH", uid, "(BODY.PEEK[HEADER.FIELDS (MESSAGE-ID REFERENCES)])"
        )
        if status != "OK":
            raise BridgeError("Unable to read the message being replied to")
        raw = self._extract_fetch_bytes(data)
        if raw is None:
            raise BridgeError("The message being replied to was not found")
        header = BytesParser(policy=policy.default).parsebytes(raw)
        raw_parent_id = _header_text(header, "Message-ID")
        if not raw_parent_id:
            raise BridgeError("The message being replied to carries no Message-ID to thread on")
        parent_id = validate_message_id(raw_parent_id, error=BridgeError)
        if parent_id != message_id:
            raise BridgeError(
                "The message at that UID no longer carries reply_to_message_id. Re-read the "
                "message and confirm the reply again."
            )
        return build_references(parse_message_ids(_header_text(header, "References")), parent_id)

    @staticmethod
    def _require_uidvalidity(client: imaplib.IMAP4, folder: str) -> str:
        resp_fn = getattr(client, "response", None)
        if callable(resp_fn):
            _code, values = resp_fn("UIDVALIDITY")
            if isinstance(values, list):
                for raw in reversed(values):
                    if isinstance(raw, bytes):
                        decoded = raw.decode("ascii", errors="ignore").strip()
                        if decoded.isdigit() and int(decoded) > 0:
                            return decoded
        raise BridgeError(
            f"Mailbox {folder!r} did not report a valid UIDVALIDITY",
            code="UIDVALIDITY_MISSING",
        )

    @classmethod
    def _fetch_header_records_batched(
        cls,
        client: imaplib.IMAP4,
        uids: Sequence[str],
        fetch_spec: str,
    ) -> list[tuple[str, str, Message]]:
        records: list[tuple[str, str, Message]] = []
        if not uids:
            return records
        for offset in range(0, len(uids), HEADER_FETCH_BATCH_SIZE):
            chunk = [
                uid for uid in uids[offset : offset + HEADER_FETCH_BATCH_SIZE] if uid.isdigit()
            ]
            if not chunk:
                continue
            status, data = client.uid("FETCH", ",".join(chunk), fetch_spec)
            if status != "OK" or not data:
                raise BridgeError("Unable to fetch message headers")
            index = 0
            fallback_uid = chunk[0] if len(chunk) == 1 else None
            while index < len(data):
                item = data[index]
                if (
                    isinstance(item, tuple)
                    and len(item) == 2
                    and isinstance(item[0], bytes)
                    and isinstance(item[1], bytes)
                ):
                    meta_bytes = item[0]
                    if index + 1 < len(data) and isinstance(data[index + 1], bytes):
                        meta_bytes = meta_bytes + b" " + data[index + 1]
                    meta_str = meta_bytes.decode(errors="replace")
                    uid_match = _UID_TOKEN_RE.search(meta_str)
                    uid_str = uid_match.group(1) if uid_match is not None else fallback_uid
                    if uid_str is not None and uid_str.isdigit():
                        parsed_msg = BytesParser(policy=policy.compat32).parsebytes(
                            item[1], headersonly=True
                        )
                        records.append((uid_str, meta_str, parsed_msg))
                index += 1
        return records

    @classmethod
    def _fetch_summaries_batched(
        cls,
        client: imaplib.IMAP4,
        uids: Sequence[str],
    ) -> list[dict[str, Any]]:
        if not uids:
            return []
        fetched = cls._fetch_header_records_batched(
            client,
            uids,
            "(UID FLAGS INTERNALDATE RFC822.SIZE "
            "BODY.PEEK[HEADER.FIELDS (FROM TO CC SUBJECT DATE MESSAGE-ID)])",
        )
        summaries: list[dict[str, Any]] = []
        for uid_str, meta_str, message in fetched:
            flags = _parse_imap_flags(meta_str)
            size_match = _RFC822_SIZE_RE.search(meta_str)
            raw_date = _header_text(message, "Date")
            summaries.append(
                {
                    "uid": uid_str,
                    "from": _clean_header(_header_text(message, "From")),
                    "to": _clean_header(_header_text(message, "To")),
                    "cc": _clean_header(_header_text(message, "Cc")),
                    "subject": _clean_header(_header_text(message, "Subject")),
                    "date": _clean_header(raw_date),
                    "message_id": _threadable_message_id(message),
                    "unread": "\\seen" not in flags,
                    "starred": "\\flagged" in flags,
                    "size_bytes": int(size_match.group(1)) if size_match else None,
                    "_sort_ts": resolve_message_timestamp(raw_date, meta_str),
                }
            )
        return summaries

    @classmethod
    def _locate_exact_message_ids(
        cls,
        client: imaplib.IMAP4,
        wanted_ids: set[str],
    ) -> dict[str, list[str]]:
        if not wanted_ids:
            return {}
        status, data = client.uid("SEARCH", "ALL")
        if status != "OK":
            raise BridgeError("Unable to search target mailbox for undo")
        raw_uids = data[0] if data and isinstance(data[0], bytes) else b""
        all_uids = [token.decode("ascii") for token in raw_uids.split() if token.isdigit()]

        if len(all_uids) <= max(2_000, len(wanted_ids) * 20):
            candidate_uids = all_uids
        else:
            seen_candidates: set[str] = set()
            candidate_uids = []
            for mid in sorted(wanted_ids):
                st, srch = client.uid("SEARCH", "HEADER", "Message-ID", _safe_search_text(mid))
                if st != "OK" or not srch or not isinstance(srch[0], bytes):
                    continue
                for raw_uid in srch[0].split():
                    uid_str = raw_uid.decode("ascii", errors="ignore")
                    if uid_str.isdigit() and uid_str not in seen_candidates:
                        seen_candidates.add(uid_str)
                        candidate_uids.append(uid_str)

        fetched = cls._fetch_header_records_batched(
            client,
            candidate_uids,
            "(UID BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)])",
        )
        matched: dict[str, list[str]] = {}
        for uid_str, _meta_str, header_msg in fetched:
            raw_values = header_msg.get_all("Message-ID") or []
            if len(raw_values) != 1:
                continue
            exact_mid = _header_text(header_msg, "Message-ID")
            if exact_mid in wanted_ids:
                matched.setdefault(exact_mid, []).append(uid_str)
        return matched

    @staticmethod
    def _select(client: imaplib.IMAP4, folder: str, *, readonly: bool = True) -> None:
        safe = _safe_folder(folder)
        status, _ = client.select(f'"{safe}"', readonly=readonly)
        if status != "OK":
            raise BridgeError(f"Unable to open mailbox {folder!r}")

    def _fetch_message_and_flags(
        self, client: imaplib.IMAP4, uid: str
    ) -> tuple[Message, frozenset[str]]:
        """Fetch one message via BODY.PEEK within the raw byte ceiling without marking it read."""
        ceiling = self._max_raw_fetch_bytes
        status, size_data = client.uid("FETCH", uid, "(RFC822.SIZE FLAGS)")
        if status != "OK":
            raise BridgeError("Unable to read message")
        if not size_data or all(item is None for item in size_data):
            raise BridgeError("Message not found")
        size_metadata = _extract_fetch_metadata(size_data)
        size_match = _RFC822_SIZE_RE.search(size_metadata)
        if size_match is not None and int(size_match.group(1)) > ceiling:
            raise BridgeError("Message exceeds maximum safe fetch size")

        status, data = client.uid("FETCH", uid, f"(BODY.PEEK[]<0.{ceiling + 1}> FLAGS)")
        if status != "OK":
            raise BridgeError("Unable to read message")
        raw = self._extract_fetch_bytes(data)
        if raw is None:
            raise BridgeError("Message not found")
        if len(raw) > ceiling:
            raise BridgeError("Message exceeds maximum safe fetch size")
        fetch_metadata = _extract_fetch_metadata(data)
        flags = _parse_imap_flags(fetch_metadata) or _parse_imap_flags(size_metadata)
        return BytesParser(policy=policy.default).parsebytes(raw), flags

    @staticmethod
    def _fetch_summary(client: imaplib.IMAP4, uid: bytes) -> dict[str, Any] | None:
        uid_str = uid.decode(errors="replace")
        if not uid_str.isdigit():
            return None
        status, data = client.uid(
            "FETCH",
            uid_str,
            "(BODY.PEEK[HEADER.FIELDS (FROM TO CC SUBJECT DATE MESSAGE-ID)] FLAGS RFC822.SIZE)",
        )
        if status != "OK":
            return None
        raw = ProtonBridgeClient._extract_fetch_bytes(data)
        if raw is None:
            return None
        message = BytesParser(policy=policy.default).parsebytes(raw)
        metadata = _extract_fetch_metadata(data)
        flags = _parse_imap_flags(metadata)
        size_match = _RFC822_SIZE_RE.search(metadata)
        return {
            "uid": uid_str,
            "from": _clean_header(_header_text(message, "From")),
            "to": _clean_header(_header_text(message, "To")),
            "cc": _clean_header(_header_text(message, "Cc")),
            "subject": _clean_header(_header_text(message, "Subject")),
            "date": _clean_header(_header_text(message, "Date")),
            "message_id": _threadable_message_id(message),
            "unread": "\\seen" not in flags,
            "starred": "\\flagged" in flags,
            "size_bytes": int(size_match.group(1)) if size_match else None,
        }

    @staticmethod
    def _extract_fetch_bytes(data: list[Any]) -> bytes | None:
        for item in data:
            if isinstance(item, tuple) and len(item) == 2 and isinstance(item[1], bytes):
                return item[1]
        return None

    @staticmethod
    def _body_as_text(message: Message) -> str:
        plain_parts: list[str] = []
        raw_html_parts: list[str] = []
        parts = message.walk() if message.is_multipart() else [message]
        for part in parts:
            if part.get_content_disposition() == "attachment":
                continue
            content_type = part.get_content_type()
            if content_type not in {"text/plain", "text/html"}:
                continue
            content: str | None = None
            if isinstance(part, EmailMessage):
                try:
                    decoded = part.get_content()
                except (LookupError, UnicodeDecodeError):
                    decoded = None
                content = decoded if isinstance(decoded, str) else None
            if content is None:
                payload = part.get_payload(decode=True)
                if not isinstance(payload, bytes):
                    continue
                charset = part.get_content_charset() or "utf-8"
                try:
                    content = payload.decode(charset, errors="replace")
                except LookupError:
                    content = payload.decode("utf-8", errors="replace")
            if content_type == "text/plain":
                plain_parts.append(strip_untrusted_text(content))
            else:
                raw_html_parts.append(content)
        chosen = plain_parts or [html_to_plain_text(chunk) for chunk in raw_html_parts]
        value = strip_untrusted_text("\n\n".join(chosen))
        return re.sub(r"\n{3,}", "\n\n", value).strip()

    @staticmethod
    def _attachment_metadata(message: Message) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        for attachment_index, part in enumerate(ProtonBridgeClient._attachment_parts(message)):
            payload = part.get_payload(decode=True)
            if not isinstance(payload, bytes):
                payload = b""
            filename = _clean_filename(part.get_filename())
            content_type = part.get_content_type()
            items.append(
                {
                    "attachment_index": attachment_index,
                    "filename": filename,
                    "content_type": content_type,
                    "size_bytes": len(payload),
                    "text_extractable": (
                        content_type in ReceivedAttachmentTextExtractor.supported_content_types
                    ),
                    "pdf_exportable": is_pdf_attachment(content_type, filename),
                }
            )
        return items

    @staticmethod
    def _attachment_parts(message: Message) -> list[Message]:
        return [
            part
            for part in message.walk()
            if part.get_filename() or part.get_content_disposition() == "attachment"
        ]
