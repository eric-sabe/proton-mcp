"""Bulk move planning, single-use execution state, undo journal, and unsubscribe parsing."""

from __future__ import annotations

import contextlib
import datetime
import json
import re
import secrets
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from email.utils import getaddresses, parsedate_to_datetime
from pathlib import Path
from typing import Any, Final

from .addresses import validate_address
from .errors import BridgeError
from .message_ids import validate_message_id
from .platform_services import PrivacyError, services
from .sanitize import _strip_rfc5322_comments, strip_untrusted_text

PLAN_TTL_SECONDS: Final[float] = 15.0 * 60.0
MAX_PLAN_MATCHES: Final[int] = 1_000
MAX_PLAN_SAMPLES: Final[int] = 25
MOVE_BATCH_SIZE: Final[int] = 100
HEADER_FETCH_BATCH_SIZE: Final[int] = 200
MAX_FROM_FILTERS: Final[int] = 25
MAX_SUBJECT_FILTERS: Final[int] = 25
MAX_FILTER_TEXT_CHARS: Final[int] = 500
MAX_UNDO_LOG_BYTES: Final[int] = 16 * 1024 * 1024

_FORBIDDEN_BULK_SOURCES: Final[frozenset[str]] = frozenset(
    {
        "all mail",
        "starred",
        "trash",
        "drafts",
        "sent",
        "labels",
    }
)
_DOMAIN_LABEL_RE: Final[re.Pattern[str]] = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_ISO_DATE_RE: Final[re.Pattern[str]] = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_INTERNALDATE_RE: Final[re.Pattern[str]] = re.compile(r'INTERNALDATE\s+"([^"]+)"', re.IGNORECASE)
_BATCH_ID_RE: Final[re.Pattern[str]] = re.compile(r"^bm_[0-9a-f]{24}$")
_PLAN_ID_RE: Final[re.Pattern[str]] = re.compile(r"^plan_[0-9a-f]{32}$")
_ONE_CLICK_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:^|;|\s)List-Unsubscribe\s*=\s*One-Click(?:$|;|\s)",
    re.IGNORECASE,
)
_ANGLE_URI_RE: Final[re.Pattern[str]] = re.compile(r"<([^<>]+)>")


def validate_bulk_source_folder(source_folder: str, available_folders: Sequence[str]) -> None:
    """Refuse virtual/system/label mailboxes as bulk move sources and require existence."""
    lowered = source_folder.strip().casefold()
    if lowered in _FORBIDDEN_BULK_SOURCES or lowered.startswith("labels/"):
        raise BridgeError(
            f"Bulk move from {source_folder!r} is not allowed; All Mail, Starred, Trash, Drafts, "
            "Sent, and Labels/* are refused",
            code="BULK_SOURCE_FORBIDDEN",
        )
    if source_folder not in available_folders:
        raise BridgeError(
            f"Source mailbox {source_folder!r} does not exist",
            code="MAILBOX_NOT_FOUND",
        )


def validate_bulk_target_folder(
    target_folder: str,
    source_folder: str,
    available_folders: Sequence[str],
) -> None:
    """Allow only Trash, Archive, or an existing Folders/* mailbox distinct from source_folder."""
    if target_folder == source_folder:
        raise BridgeError(
            "source_folder and target_folder must differ",
            code="BULK_TARGET_FORBIDDEN",
        )
    allowed_shape = target_folder in {"Trash", "Archive"} or (
        target_folder.startswith("Folders/")
        and bool(target_folder.removeprefix("Folders/").strip())
    )
    if not allowed_shape:
        raise BridgeError(
            f"Bulk move target {target_folder!r} is not allowed; choose Trash, Archive, or an "
            "existing Folders/* mailbox",
            code="BULK_TARGET_FORBIDDEN",
        )
    if target_folder not in available_folders:
        raise BridgeError(
            f"Target mailbox {target_folder!r} does not exist",
            code="MAILBOX_NOT_FOUND",
        )


@dataclass(frozen=True, slots=True)
class FromFilter:
    """Compiled sender filter matching either an exact address or a domain plus subdomains."""

    raw: str
    kind: str  # "address" | "domain"
    normalized: str
    imap_token: str

    def matches_address(self, parsed_address: str) -> bool:
        candidate = parsed_address.strip().casefold()
        if "@" not in candidate:
            return False
        if self.kind == "address":
            return candidate == self.normalized
        local, _, domain = candidate.rpartition("@")
        if not local or not domain:
            return False
        return domain == self.normalized or domain.endswith("." + self.normalized)


def compile_from_filters(from_addresses: Sequence[str]) -> tuple[FromFilter, ...]:
    """Validate 1..25 exact addresses or @domain.tld patterns."""
    if not 1 <= len(from_addresses) <= MAX_FROM_FILTERS:
        raise BridgeError(
            f"from_addresses must contain 1 to {MAX_FROM_FILTERS} entries",
            code="INVALID_FILTER",
        )
    compiled: list[FromFilter] = []
    seen: set[tuple[str, str]] = set()
    for raw_item in from_addresses:
        if not isinstance(raw_item, str) or "\r" in raw_item or "\n" in raw_item:
            raise BridgeError("Invalid entry in from_addresses", code="INVALID_FILTER")
        entry = raw_item.strip()
        if not entry:
            raise BridgeError("from_addresses entries must not be blank", code="INVALID_FILTER")
        if entry.startswith("@"):
            domain = entry[1:].casefold()
            labels = domain.split(".")
            if (
                len(domain) > 253
                or len(labels) < 2
                or any(not label or _DOMAIN_LABEL_RE.fullmatch(label) is None for label in labels)
            ):
                raise BridgeError(
                    f"Invalid domain filter {raw_item!r}; write domains as '@example.com'",
                    code="INVALID_FILTER",
                )
            key = ("domain", domain)
            if key not in seen:
                seen.add(key)
                compiled.append(
                    FromFilter(raw=entry, kind="domain", normalized=domain, imap_token=domain)
                )
        else:
            validated = validate_address(entry, error=BridgeError)
            exact = validated.casefold()
            key = ("address", exact)
            if key not in seen:
                seen.add(key)
                compiled.append(
                    FromFilter(raw=validated, kind="address", normalized=exact, imap_token=exact)
                )
    return tuple(compiled)


def validate_subject_terms(name: str, terms: Sequence[str] | None) -> tuple[str, ...]:
    """Validate optional literal subject substring lists and normalize to casefolded terms."""
    if terms is None:
        return ()
    if len(terms) > MAX_SUBJECT_FILTERS:
        raise BridgeError(
            f"{name} may contain at most {MAX_SUBJECT_FILTERS} terms",
            code="INVALID_FILTER",
        )
    normalized: list[str] = []
    for item in terms:
        if not isinstance(item, str) or "\r" in item or "\n" in item:
            raise BridgeError(f"{name} contains an invalid string", code="INVALID_FILTER")
        if not item.strip() or len(item) > MAX_FILTER_TEXT_CHARS:
            raise BridgeError(
                f"{name} entries must be non-empty and at most {MAX_FILTER_TEXT_CHARS} characters",
                code="INVALID_FILTER",
            )
        normalized.append(item.casefold())
    return tuple(normalized)


def parse_iso_date_bound(name: str, value: str | None) -> datetime.date | None:
    if value is None:
        return None
    if not isinstance(value, str) or _ISO_DATE_RE.fullmatch(value) is None:
        raise BridgeError(f"{name} must be an ISO date (YYYY-MM-DD)", code="INVALID_FILTER")
    try:
        return datetime.date.fromisoformat(value)
    except ValueError as exc:
        raise BridgeError(
            f"{name} must be a valid calendar date (YYYY-MM-DD)",
            code="INVALID_FILTER",
        ) from exc


def extract_parsed_from_addresses(raw_from_headers: Sequence[str]) -> tuple[str, ...]:
    """Extract normalized addr-spec values from raw From headers, ignoring display names.

    Passes raw RFC 5322 headers to ``getaddresses`` without pre-decoding RFC 2047 display
    names so encoded words inside display names cannot smuggle synthetic addresses.
    """
    if not raw_from_headers:
        return ()
    extracted: list[str] = []
    seen: set[str] = set()
    for _display_name, addr_spec in getaddresses(list(raw_from_headers)):
        candidate = addr_spec.strip().casefold()
        if not candidate or "@" not in candidate or " " in candidate:
            continue
        local, _, domain = candidate.rpartition("@")
        if not local or not domain:
            continue
        if candidate not in seen:
            seen.add(candidate)
            extracted.append(candidate)
    return tuple(extracted)


def parse_rfc5322_date_utc(date_text: str) -> datetime.datetime | None:
    """Parse an RFC 5322 Date header into a UTC datetime, or None when absent/invalid."""
    cleaned = date_text.strip()
    if not cleaned:
        return None
    try:
        parsed = parsedate_to_datetime(cleaned)
        if parsed.tzinfo is None:
            return parsed.replace(tzinfo=datetime.UTC)
        return parsed.astimezone(datetime.UTC)
    except (TypeError, ValueError, IndexError, OverflowError):
        return None


def parse_internaldate_utc(fetch_metadata: str) -> datetime.datetime | None:
    """Extract and parse IMAP INTERNALDATE from a FETCH metadata string into UTC."""
    match = _INTERNALDATE_RE.search(fetch_metadata)
    if match is None:
        return None
    raw_value = re.sub(r"\s+", " ", match.group(1).strip())
    for fmt in ("%d-%b-%Y %H:%M:%S %z", "%d-%b-%Y %H:%M:%S"):
        try:
            parsed = datetime.datetime.strptime(raw_value, fmt)
            if parsed.tzinfo is None:
                return parsed.replace(tzinfo=datetime.UTC)
            return parsed.astimezone(datetime.UTC)
        except ValueError:
            continue
    return parse_rfc5322_date_utc(raw_value)


def resolve_message_timestamp(
    date_header_text: str,
    fetch_metadata: str,
) -> datetime.datetime | None:
    """Return parsed Date header in UTC, falling back to IMAP INTERNALDATE when unavailable."""
    header_dt = parse_rfc5322_date_utc(date_header_text)
    if header_dt is not None:
        return header_dt
    return parse_internaldate_utc(fetch_metadata)


def build_chained_from_search_criteria(
    filters: Sequence[FromFilter], quote_fn: Callable[[str], str]
) -> list[str]:
    """Build RFC 3501 prefix-OR IMAP SEARCH tokens narrowing candidates across From filters."""
    tokens = [item.imap_token for item in filters]
    if len(tokens) == 1:
        return ["FROM", quote_fn(tokens[0])]
    criteria: list[str] = []
    for token in tokens[:-1]:
        criteria.extend(("OR", "FROM", quote_fn(token)))
    criteria.extend(("FROM", quote_fn(tokens[-1])))
    return criteria


def evenly_spaced_samples(
    items: Sequence[dict[str, Any]], max_samples: int = MAX_PLAN_SAMPLES
) -> list[dict[str, Any]]:
    """Select up to ``max_samples`` items evenly spaced across ``items`` from start to end."""
    total = len(items)
    if total <= max_samples:
        return list(items)
    if max_samples == 1:
        return [items[0]]
    indices = [round(index * (total - 1) / (max_samples - 1)) for index in range(max_samples)]
    return [items[idx] for idx in indices]


@dataclass(slots=True)
class BulkMovePlan:
    """In-memory single-use bulk move plan bound to exact UIDs, UIDVALIDITY, and endpoints."""

    plan_id: str
    created_monotonic: float
    expires_at_utc: str
    source_folder: str
    target_folder: str
    uidvalidity: str
    uids: tuple[str, ...]
    include_starred: bool
    consumed: bool = False


class BulkMovePlanStore:
    """Thread-safe in-memory store for single-use 15-minute bulk move plans."""

    def __init__(
        self,
        *,
        ttl_seconds: float = PLAN_TTL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
        max_plans: int = 256,
    ) -> None:
        self._ttl_seconds = ttl_seconds
        self._clock = clock
        self._max_plans = max_plans
        self._plans: dict[str, BulkMovePlan] = {}
        self._lock = threading.Lock()

    def create(
        self,
        *,
        source_folder: str,
        target_folder: str,
        uidvalidity: str,
        uids: Sequence[str],
        include_starred: bool,
    ) -> BulkMovePlan:
        now_mono = self._clock()
        expires_utc = (
            (datetime.datetime.now(datetime.UTC) + datetime.timedelta(seconds=self._ttl_seconds))
            .isoformat()
            .replace("+00:00", "Z")
        )
        plan = BulkMovePlan(
            plan_id=f"plan_{secrets.token_hex(16)}",
            created_monotonic=now_mono,
            expires_at_utc=expires_utc,
            source_folder=source_folder,
            target_folder=target_folder,
            uidvalidity=uidvalidity,
            uids=tuple(uids),
            include_starred=include_starred,
            consumed=False,
        )
        with self._lock:
            self._prune_locked(now_mono)
            if len(self._plans) >= self._max_plans:
                oldest_key = min(self._plans, key=lambda key: self._plans[key].created_monotonic)
                del self._plans[oldest_key]
            self._plans[plan.plan_id] = plan
        return plan

    def consume_for_execution(self, plan_id: str, expected_count: int) -> BulkMovePlan:
        """Validate and atomically mark a single-use plan consumed before IMAP execution."""
        if not isinstance(plan_id, str) or _PLAN_ID_RE.fullmatch(plan_id) is None:
            raise BridgeError("Unknown bulk move plan_id", code="PLAN_UNKNOWN")
        now_mono = self._clock()
        with self._lock:
            plan = self._plans.get(plan_id)
            if plan is None:
                raise BridgeError("Unknown bulk move plan_id", code="PLAN_UNKNOWN")
            if plan.consumed:
                raise BridgeError(
                    "Bulk move plan_id has already been used; run plan_bulk_move again",
                    code="PLAN_ALREADY_USED",
                )
            if (now_mono - plan.created_monotonic) > self._ttl_seconds:
                raise BridgeError(
                    "Bulk move plan_id has expired after 15 minutes; run plan_bulk_move again",
                    code="PLAN_EXPIRED",
                )
            if expected_count != len(plan.uids):
                raise BridgeError(
                    f"expected_count ({expected_count}) does not match planned count "
                    f"({len(plan.uids)})",
                    code="PLAN_COUNT_MISMATCH",
                )
            plan.consumed = True
            return plan

    def _prune_locked(self, now_mono: float) -> None:
        expired_keys = [
            key
            for key, item in self._plans.items()
            if (now_mono - item.created_monotonic) > self._ttl_seconds and item.consumed
        ]
        for key in expired_keys:
            del self._plans[key]


class BulkUndoLog:
    """Private 0600 JSONL undo log storing batch_id, folders, timestamp, and Message-IDs only."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)

    def record(
        self,
        *,
        source_folder: str,
        target_folder: str,
        message_ids: Sequence[str | None],
    ) -> tuple[str, str]:
        """Append one 0600 undo record and return ``(batch_id, timestamp_utc)``."""
        batch_id = f"bm_{secrets.token_hex(12)}"
        timestamp = datetime.datetime.now(datetime.UTC).isoformat().replace("+00:00", "Z")
        sanitized_ids: list[str | None] = []
        for item in message_ids:
            if item is None or item == "":
                sanitized_ids.append(None)
            else:
                sanitized_ids.append(validate_message_id(item, error=BridgeError))

        entry: dict[str, Any] = {
            "batch_id": batch_id,
            "source_folder": source_folder,
            "target_folder": target_folder,
            "timestamp": timestamp,
            "message_ids": sanitized_ids,
        }
        line = (json.dumps(entry, separators=(",", ":")) + "\n").encode("utf-8")
        platform = services()
        try:
            platform.ensure_private_directory(self.path.parent)
            if not self.path.exists() and not self.path.is_symlink():
                with contextlib.suppress(FileExistsError):
                    platform.create_private_file(self.path)
            platform.append_to_private_file(self.path, line)
        except PrivacyError as exc:
            raise BridgeError(
                "Bulk move undo log has unsafe permissions or could not be written",
                code="UNDO_LOG_PERMISSIONS",
            ) from exc
        return batch_id, timestamp

    def load(self, batch_id: str) -> dict[str, Any]:
        """Read and return the recorded entry for ``batch_id``."""
        if not isinstance(batch_id, str) or _BATCH_ID_RE.fullmatch(batch_id) is None:
            raise BridgeError("Unknown bulk move batch_id", code="BATCH_UNKNOWN")
        platform = services()
        try:
            raw = platform.read_private_file(self.path, max_bytes=MAX_UNDO_LOG_BYTES)
        except PrivacyError as exc:
            if exc.code == "CONFIG_MISSING":
                raise BridgeError("Unknown bulk move batch_id", code="BATCH_UNKNOWN") from exc
            raise BridgeError(
                "Bulk move undo log has unsafe permissions or could not be read",
                code="UNDO_LOG_PERMISSIONS",
            ) from exc
        if len(raw) > MAX_UNDO_LOG_BYTES:
            raise BridgeError("Bulk move undo log exceeds safe size limit", code="UNDO_LOG_INVALID")
        for raw_line in raw.decode("utf-8", errors="replace").splitlines():
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                record = json.loads(stripped)
            except ValueError:
                continue
            if isinstance(record, dict) and record.get("batch_id") == batch_id:
                return record
        raise BridgeError("Unknown bulk move batch_id", code="BATCH_UNKNOWN")


def parse_unsubscribe_headers(
    raw_list_unsubscribe: Sequence[str],
    raw_list_unsubscribe_post: Sequence[str],
) -> dict[str, Any]:
    """Parse RFC 2369 List-Unsubscribe and RFC 8058 List-Unsubscribe-Post headers safely."""
    https_urls: list[str] = []
    http_urls: list[str] = []
    mailto_uris: list[str] = []
    seen: set[str] = set()
    ignored_schemes = 0

    for raw_header in raw_list_unsubscribe:
        cleaned = _strip_rfc5322_comments(strip_untrusted_text(str(raw_header)))
        for match in _ANGLE_URI_RE.finditer(cleaned):
            compact = re.sub(r"\s+", "", match.group(1)).strip()
            if not compact or compact in seen:
                continue
            lowered = compact.casefold()
            if lowered.startswith("https://") and len(compact) > len("https://"):
                seen.add(compact)
                https_urls.append(compact)
            elif lowered.startswith("http://") and len(compact) > len("http://"):
                seen.add(compact)
                http_urls.append(compact)
            elif lowered.startswith("mailto:") and len(compact) > len("mailto:"):
                seen.add(compact)
                mailto_uris.append(compact)
            else:
                ignored_schemes += 1

    post_values: list[str] = []
    post_one_click = False
    for raw_post in raw_list_unsubscribe_post:
        cleaned_post = re.sub(
            r"\s+",
            " ",
            _strip_rfc5322_comments(strip_untrusted_text(str(raw_post))),
        ).strip()
        if cleaned_post:
            post_values.append(cleaned_post)
            if _ONE_CLICK_RE.search(cleaned_post) is not None:
                post_one_click = True

    return {
        "https_urls": https_urls,
        "http_urls": http_urls,
        "mailto_uris": mailto_uris,
        "ignored_schemes": ignored_schemes,
        "list_unsubscribe_post": "; ".join(post_values),
        "list_unsubscribe_post_one_click": post_one_click,
        # RFC 8058 Section 3.1 requires both List-Unsubscribe=One-Click and an HTTPS URI.
        "one_click_supported": bool(post_one_click and https_urls),
    }
