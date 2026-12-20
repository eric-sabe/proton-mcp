"""Pure-Python PDF 1.4 receipt renderer with zero HTML execution or external fetches."""

from __future__ import annotations

import re
import textwrap
import unicodedata
from typing import Final

from .sanitize import strip_untrusted_text

PAGE_WIDTH_PT: Final[int] = 612
PAGE_HEIGHT_PT: Final[int] = 792
MARGIN_LEFT_PT: Final[int] = 54
MARGIN_RIGHT_PT: Final[int] = 54
MARGIN_TOP_PT: Final[int] = 54
MARGIN_BOTTOM_PT: Final[int] = 54
MAX_RENDERED_PDF_PAGES: Final[int] = 50

_TITLE_FONT_SIZE: Final[float] = 12.0
_TITLE_LEADING: Final[float] = 16.0
_HEADER_FONT_SIZE: Final[float] = 9.5
_HEADER_LEADING: Final[float] = 13.0
_BODY_FONT_SIZE: Final[float] = 10.0
_BODY_LEADING: Final[float] = 13.5
_FOOTER_FONT_SIZE: Final[float] = 8.5

_BODY_WRAP_CHARS: Final[int] = 86
_HEADER_WRAP_CHARS: Final[int] = 78
_TITLE_WRAP_CHARS: Final[int] = 68

_UNICODE_SUBSTITUTIONS: Final[dict[str, str]] = {
    "\u00a0": " ",
    "\u2007": " ",
    "\u202f": " ",
    "\u2010": "-",
    "\u2011": "-",
    "\u2012": "-",
    "\u2212": "-",
}


def _to_winansi_bytes(text: str) -> bytes:
    """Encode sanitized text into PDF WinAnsiEncoding (CP1252) with safe fallbacks."""
    cleaned = strip_untrusted_text(text).expandtabs(4)
    out = bytearray()
    for ch in cleaned:
        mapped = _UNICODE_SUBSTITUTIONS.get(ch, ch)
        try:
            out.extend(mapped.encode("cp1252"))
            continue
        except UnicodeEncodeError:
            pass
        decomposed = unicodedata.normalize("NFKD", mapped)
        encoded = decomposed.encode("cp1252", errors="ignore")
        if encoded:
            out.extend(encoded)
        else:
            out.extend(b"?")
    return bytes(out)


def _pdf_literal(text: str) -> bytes:
    """Format a string as a parenthesized PDF literal string."""
    raw = _to_winansi_bytes(text)
    escaped = (
        raw.replace(b"\\", b"\\\\")
        .replace(b"(", b"\\(")
        .replace(b")", b"\\)")
        .replace(b"\r", b" ")
        .replace(b"\n", b" ")
    )
    return b"(" + escaped + b")"


def _wrap_preserve_paragraphs(text: str, width: int) -> list[str]:
    """Word-wrap text to ``width`` columns while preserving intentional blank lines."""
    normalized = strip_untrusted_text(text).replace("\r\n", "\n").replace("\r", "\n")
    lines: list[str] = []
    for raw_line in normalized.split("\n"):
        expanded = raw_line.expandtabs(4).rstrip()
        if not expanded:
            lines.append("")
            continue
        wrapped = textwrap.wrap(
            expanded,
            width=width,
            replace_whitespace=False,
            drop_whitespace=True,
            break_long_words=True,
            break_on_hyphens=False,
        )
        lines.extend(wrapped or [""])
    return lines


def _single_line(value: str) -> str:
    return re.sub(r"\s+", " ", strip_untrusted_text(value)).strip()


def render_email_receipt_pdf(
    *,
    uid: str,
    folder: str,
    subject: str,
    from_address: str,
    to_address: str,
    cc_address: str = "",
    reply_to_address: str = "",
    date: str = "",
    message_id: str = "",
    authentication: dict[str, str] | None = None,
    body_text: str,
    max_pages: int = MAX_RENDERED_PDF_PAGES,
) -> tuple[bytes, int, bool]:
    """Render sanitized email metadata and plain text into an inert multi-page PDF 1.4 document.

    Returns ``(pdf_bytes, page_count, page_truncated)``. No external resources, images,
    scripts, actions, hyperlinks, or fonts are embedded or fetched.
    """
    if not 1 <= max_pages <= MAX_RENDERED_PDF_PAGES:
        raise ValueError(f"max_pages must be between 1 and {MAX_RENDERED_PDF_PAGES}")

    clean_subject = _single_line(subject) or "(no subject)"
    header_rows: list[tuple[str, str]] = [
        ("Subject:", clean_subject),
        ("From:", _single_line(from_address) or "(unknown sender)"),
        ("To:", _single_line(to_address) or "(unspecified)"),
    ]
    if clean_cc := _single_line(cc_address):
        header_rows.append(("Cc:", clean_cc))
    if clean_reply_to := _single_line(reply_to_address):
        header_rows.append(("Reply-To:", clean_reply_to))
    header_rows.append(("Date:", _single_line(date) or "(unspecified)"))
    if clean_mid := _single_line(message_id):
        header_rows.append(("Message-ID:", clean_mid))
    header_rows.append(("Mailbox:", f"{_single_line(folder)} (UID {_single_line(uid)})"))
    if authentication:
        auth_summary = "  ".join(
            f"{key.upper()}={_single_line(val)}"
            for key in ("spf", "dkim", "dmarc")
            if (val := authentication.get(key))
        )
        if auth_summary:
            header_rows.append(("Auth:", auth_summary))

    title_lines = _wrap_preserve_paragraphs(clean_subject, _TITLE_WRAP_CHARS)[:3]
    formatted_headers: list[tuple[str, list[str]]] = []
    for label, value in header_rows:
        value_lines = _wrap_preserve_paragraphs(value, _HEADER_WRAP_CHARS)[:4]
        formatted_headers.append((label, value_lines or [""]))

    body_lines = _wrap_preserve_paragraphs(body_text, _BODY_WRAP_CHARS)
    if not any(line.strip() for line in body_lines):
        body_lines = ["(empty message body)"]

    page_streams: list[list[bytes]] = []
    body_index = 0
    page_truncated = False

    while body_index < len(body_lines) or not page_streams:
        if len(page_streams) >= max_pages:
            page_truncated = True
            break

        commands: list[bytes] = []
        y = float(PAGE_HEIGHT_PT - MARGIN_TOP_PT)

        if not page_streams:
            # Page 1 receipt header block.
            commands.append(b"0.12 0.12 0.12 rg")
            for t_line in title_lines:
                commands.append(
                    b"BT /F2 "
                    + f"{_TITLE_FONT_SIZE:.1f}".encode("ascii")
                    + b" Tf "
                    + f"{MARGIN_LEFT_PT} {y:.1f}".encode("ascii")
                    + b" Td "
                    + _pdf_literal(t_line)
                    + b" Tj ET"
                )
                y -= _TITLE_LEADING
            y -= 4.0

            label_x = MARGIN_LEFT_PT
            value_x = MARGIN_LEFT_PT + 68
            for label, v_lines in formatted_headers:
                commands.append(
                    b"BT /F2 "
                    + f"{_HEADER_FONT_SIZE:.1f}".encode("ascii")
                    + b" Tf "
                    + f"{label_x} {y:.1f}".encode("ascii")
                    + b" Td "
                    + _pdf_literal(label)
                    + b" Tj ET"
                )
                for idx, v_line in enumerate(v_lines):
                    if idx > 0:
                        y -= _HEADER_LEADING
                    commands.append(
                        b"BT /F1 "
                        + f"{_HEADER_FONT_SIZE:.1f}".encode("ascii")
                        + b" Tf "
                        + f"{value_x} {y:.1f}".encode("ascii")
                        + b" Td "
                        + _pdf_literal(v_line)
                        + b" Tj ET"
                    )
                y -= _HEADER_LEADING

            y -= 3.0
            rule_right = PAGE_WIDTH_PT - MARGIN_RIGHT_PT
            commands.append(
                b"0.72 0.72 0.72 RG 0.75 w "
                + f"{MARGIN_LEFT_PT} {y:.1f} m {rule_right} {y:.1f} l S".encode("ascii")
            )
            y -= 16.0

        commands.append(b"0 0 0 rg")
        min_body_y = float(MARGIN_BOTTOM_PT + 14)

        # Reserve one line on the final allowed page if remaining lines exceed capacity.
        is_last_allowed_page = len(page_streams) == max_pages - 1
        while body_index < len(body_lines) and y >= min_body_y:
            remaining_lines = len(body_lines) - body_index
            if is_last_allowed_page and remaining_lines > 1 and (y - _BODY_LEADING) < min_body_y:
                notice = f"[TRUNCATED: rendered maximum {max_pages} PDF pages]"
                commands.append(
                    b"BT /F2 "
                    + f"{_BODY_FONT_SIZE:.1f}".encode("ascii")
                    + b" Tf "
                    + f"{MARGIN_LEFT_PT} {y:.1f}".encode("ascii")
                    + b" Td "
                    + _pdf_literal(notice)
                    + b" Tj ET"
                )
                page_truncated = True
                body_index = len(body_lines)
                break

            line_text = body_lines[body_index]
            body_index += 1
            if line_text:
                commands.append(
                    b"BT /F1 "
                    + f"{_BODY_FONT_SIZE:.1f}".encode("ascii")
                    + b" Tf "
                    + f"{MARGIN_LEFT_PT} {y:.1f}".encode("ascii")
                    + b" Td "
                    + _pdf_literal(line_text)
                    + b" Tj ET"
                )
            y -= _BODY_LEADING

        page_streams.append(commands)

    total_pages = len(page_streams)
    footer_y = 30.0
    for page_num, commands in enumerate(page_streams, start=1):
        footer = f"Page {page_num} of {total_pages}  |  Proton Safe MCP sanitized email receipt"
        commands.append(
            b"0.42 0.42 0.42 rg BT /F1 "
            + f"{_FOOTER_FONT_SIZE:.1f}".encode("ascii")
            + b" Tf "
            + f"{MARGIN_LEFT_PT} {footer_y:.1f}".encode("ascii")
            + b" Td "
            + _pdf_literal(footer)
            + b" Tj ET"
        )

    return _assemble_pdf_document(page_streams), total_pages, page_truncated


def _assemble_pdf_document(page_streams: list[list[bytes]]) -> bytes:
    """Serialize PDF 1.4 objects and exact byte-offset cross-reference table."""
    # Object IDs:
    # 1: Catalog, 2: Pages, 3: Font Helvetica (/F1), 4: Font Helvetica-Bold (/F2)
    # For each page i (0-based): page_obj = 5 + 2*i, content_obj = 6 + 2*i
    objects: dict[int, bytes] = {
        1: b"<< /Type /Catalog /Pages 2 0 R >>",
        3: b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
        4: (
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold "
            b"/Encoding /WinAnsiEncoding >>"
        ),
    }

    kids_refs: list[bytes] = []
    for idx, commands in enumerate(page_streams):
        page_id = 5 + 2 * idx
        content_id = 6 + 2 * idx
        kids_refs.append(f"{page_id} 0 R".encode("ascii"))
        stream_body = b"\n".join(commands)
        objects[content_id] = (
            b"<< /Length "
            + str(len(stream_body)).encode("ascii")
            + b" >>\nstream\n"
            + stream_body
            + b"\nendstream"
        )
        objects[page_id] = (
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 "
            + f"{PAGE_WIDTH_PT} {PAGE_HEIGHT_PT}".encode("ascii")
            + b"] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents "
            + f"{content_id} 0 R".encode("ascii")
            + b" >>"
        )

    objects[2] = (
        b"<< /Type /Pages /Kids ["
        + b" ".join(kids_refs)
        + b"] /Count "
        + str(len(page_streams)).encode("ascii")
        + b" >>"
    )

    max_id = max(objects)
    buf = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: dict[int, int] = {}
    for obj_id in range(1, max_id + 1):
        offsets[obj_id] = len(buf)
        buf.extend(f"{obj_id} 0 obj\n".encode("ascii"))
        buf.extend(objects[obj_id])
        buf.extend(b"\nendobj\n")

    xref_offset = len(buf)
    buf.extend(f"xref\n0 {max_id + 1}\n".encode("ascii"))
    buf.extend(b"0000000000 65535 f \n")
    for obj_id in range(1, max_id + 1):
        buf.extend(f"{offsets[obj_id]:010d} 00000 n \n".encode("ascii"))

    buf.extend(
        b"trailer\n<< /Size "
        + str(max_id + 1).encode("ascii")
        + b" /Root 1 0 R >>\nstartxref\n"
        + str(xref_offset).encode("ascii")
        + b"\n%%EOF\n"
    )
    return bytes(buf)
