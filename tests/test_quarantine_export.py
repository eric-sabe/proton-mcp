"""Tests for fixed-quarantine PDF attachment and email-receipt PDF export tools."""

from __future__ import annotations

import asyncio
import hashlib
import io
import socket
import stat
import urllib.request
from contextlib import contextmanager
from dataclasses import replace
from email.message import EmailMessage
from pathlib import Path
from typing import Any

import pytest
from mcp.client.client import Client
from pypdf import PdfReader, PdfWriter
from test_mail import InMemoryIMAP

from proton_safe_mcp import configuration_store
from proton_safe_mcp.config import Settings
from proton_safe_mcp.configuration_store import StoredConfiguration
from proton_safe_mcp.errors import BridgeError, ConfigurationError
from proton_safe_mcp.mail import ProtonBridgeClient, _quarantine_stem
from proton_safe_mcp.pdf_render import render_email_receipt_pdf
from proton_safe_mcp.platform_services import services
from proton_safe_mcp.server import create_server


def _make_pdf(*, pages: int = 1, encrypt_with: str | None = None) -> bytes:
    writer = PdfWriter()
    for _ in range(pages):
        writer.add_blank_page(width=300, height=400)
    if encrypt_with is not None:
        writer.encrypt(encrypt_with)
    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


def _bind_imap(monkeypatch: pytest.MonkeyPatch, fake_imap: InMemoryIMAP) -> None:
    @contextmanager
    def _fake_conn(_self: ProtonBridgeClient, **_kwargs: Any) -> Any:
        yield fake_imap

    monkeypatch.setattr("proton_safe_mcp.mail.ProtonBridgeClient.connection", _fake_conn)


def test_quarantine_dir_defaults_under_state_dir_and_accepts_startup_override(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("PROTON_BRIDGE_USER", "user@example.com")
    state_root = tmp_path / "state"
    monkeypatch.setenv("PROTON_MCP_STATE_DIR", str(state_root))

    default_settings = Settings.from_env()
    assert default_settings.quarantine_dir == (state_root / "quarantine").resolve()
    assert default_settings.quarantine_dir.is_dir()

    custom_q = tmp_path / "mercury-quarantine"
    monkeypatch.setenv("PROTON_MCP_QUARANTINE_DIR", str(custom_q))
    override_settings = Settings.from_env()
    assert override_settings.quarantine_dir == custom_q.resolve()
    assert override_settings.quarantine_dir.is_dir()
    if services().name == "posix":
        assert stat.S_IMODE(override_settings.quarantine_dir.stat().st_mode) == 0o700


def test_quarantine_dir_rejects_relative_blank_root_home_and_symlink_overrides(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("PROTON_BRIDGE_USER", "user@example.com")
    monkeypatch.setenv("PROTON_MCP_STATE_DIR", str(tmp_path / "state"))

    for bad_value in ("relative/quarantine", "   ", "/", str(Path.home())):
        monkeypatch.setenv("PROTON_MCP_QUARANTINE_DIR", bad_value)
        with pytest.raises(ConfigurationError) as exc_info:
            Settings.from_env(create_directories=False)
        assert exc_info.value.code == "CONFIG_INVALID"

    if services().name == "posix":
        real_dir = tmp_path / "real-q"
        real_dir.mkdir()
        link_dir = tmp_path / "link-q"
        link_dir.symlink_to(real_dir)
        monkeypatch.setenv("PROTON_MCP_QUARANTINE_DIR", str(link_dir))
        with pytest.raises(ConfigurationError) as exc_info:
            Settings.from_env(create_directories=False)
        assert exc_info.value.code == "CONFIG_INVALID"


def test_stored_configuration_round_trips_quarantine_dir_and_rejects_bad_paths(tmp_path):
    q_dir = (tmp_path / "custom-quarantine").resolve()
    stored = StoredConfiguration(
        bridge_user="user@example.com",
        imap_port=1143,
        quarantine_dir=q_dir,
    )
    rendered = configuration_store.render(stored)
    parsed = configuration_store.parse(rendered)
    assert parsed.quarantine_dir == q_dir
    built = Settings.from_stored(parsed, create_directories=True)
    assert built.quarantine_dir == q_dir

    bad_toml = (
        'schema_version = 1\n[bridge]\nuser = "user@example.com"\n'
        '[paths]\nquarantine_dir = "relative/dir"\n'
    )
    with pytest.raises(ConfigurationError) as exc_info:
        configuration_store.parse(bad_toml)
    assert exc_info.value.code == "CONFIG_INVALID"


@pytest.mark.parametrize(
    ("raw_name", "expected"),
    [
        ("../../etc/.zshrc.pdf", "zshrc"),
        ("invoice.pdf.command", "invoice_pdf_command"),
        (".hidden.pdf", "hidden"),
        ("CON.pdf", "attachment"),
        ("LPT1.pdf", "attachment"),
        ("receipt\u202e\u200b 2026-12.PDF", "receipt_2026-12"),
        ("...", "attachment"),
    ],
)
def test_quarantine_stem_neutralizes_traversal_double_extensions_and_reserved_names(
    raw_name: str, expected: str
):
    stem = _quarantine_stem(raw_name, default="attachment")
    assert stem == expected
    assert "." not in stem
    assert "/" not in stem
    assert "\\" not in stem


def test_save_attachment_exports_plain_and_encrypted_pdfs_with_matching_sha256(
    settings, monkeypatch
):
    plain_pdf = _make_pdf(pages=2)
    encrypted_pdf = _make_pdf(pages=1, encrypt_with="sample-statement-lock")

    msg = EmailMessage()
    msg["From"] = "billing@vendor.example"
    msg["To"] = "user@example.com"
    msg["Subject"] = "March Invoices"
    msg.set_content("Attached receipts.")
    msg.add_attachment(
        plain_pdf,
        maintype="application",
        subtype="pdf",
        filename="../../March Invoice.app.pdf",
    )
    msg.add_attachment(
        encrypted_pdf,
        maintype="application",
        subtype="octet-stream",
        filename="encrypted-statement.pdf",
    )

    fake_imap = InMemoryIMAP({"INBOX": {"15": (msg.as_bytes(), ())}})
    _bind_imap(monkeypatch, fake_imap)
    srv = create_server(settings)

    async def _export_both() -> tuple[dict[str, Any], dict[str, Any]]:
        async with Client(srv) as client:
            r0 = await client.call_tool(
                "save_attachment",
                {"uid": "15", "attachment_index": 0, "folder": "INBOX"},
            )
            assert not r0.is_error
            r1 = await client.call_tool(
                "save_attachment",
                {"uid": "15", "attachment_index": 1, "folder": "INBOX"},
            )
            assert not r1.is_error
            return r0.structured_content, r1.structured_content

    saved_plain, saved_enc = asyncio.run(_export_both())

    expected_plain_sha = hashlib.sha256(plain_pdf).hexdigest()
    assert saved_plain["sha256"] == expected_plain_sha
    assert saved_plain["size_bytes"] == len(plain_pdf)
    assert saved_plain["page_count"] == 2
    assert saved_plain["encrypted"] is False
    assert saved_plain["quarantine_filename"] == f"March_Invoice_app-{expected_plain_sha[:12]}.pdf"
    plain_path = Path(saved_plain["saved_path"])
    assert plain_path.parent == settings.quarantine_dir
    assert plain_path.read_bytes() == plain_pdf

    expected_enc_sha = hashlib.sha256(encrypted_pdf).hexdigest()
    assert saved_enc["sha256"] == expected_enc_sha
    assert saved_enc["encrypted"] is True
    assert saved_enc["page_count"] is None
    enc_path = Path(saved_enc["saved_path"])
    assert enc_path.parent == settings.quarantine_dir
    assert enc_path.read_bytes() == encrypted_pdf

    if services().name == "posix":
        assert stat.S_IMODE(plain_path.stat().st_mode) == 0o600
        assert stat.S_IMODE(enc_path.stat().st_mode) == 0o600


def test_save_attachment_rejects_non_pdf_polyglot_corrupt_and_oversized_payloads(
    settings, monkeypatch
):
    valid_pdf = _make_pdf(pages=1)
    msg = EmailMessage()
    msg.set_content("Adversarial attachments")
    # 0: CSV attachment
    msg.add_attachment(b"a,b\n1,2\n", maintype="text", subtype="csv", filename="data.csv")
    # 1: Shell-script polyglot carrying %PDF- after shebang, labeled application/pdf
    msg.add_attachment(
        b"#!/bin/sh\necho pwned\n%PDF-1.4\n%%EOF\n",
        maintype="application",
        subtype="pdf",
        filename="polyglot.pdf",
    )
    # 2: Corrupt %PDF- header without valid xref/trailer
    msg.add_attachment(
        b"%PDF-1.7\ncorrupt non-pdf stream bytes",
        maintype="application",
        subtype="pdf",
        filename="corrupt.pdf",
    )
    # 3: octet-stream without .pdf extension
    msg.add_attachment(
        valid_pdf,
        maintype="application",
        subtype="octet-stream",
        filename="disguised.exe",
    )
    # 4: Valid PDF that exceeds per-call max_bytes
    msg.add_attachment(
        valid_pdf,
        maintype="application",
        subtype="pdf",
        filename="valid.pdf",
    )

    fake_imap = InMemoryIMAP({"INBOX": {"22": (msg.as_bytes(), ())}})
    client = ProtonBridgeClient(settings)

    @contextmanager
    def _conn(**_kw: Any) -> Any:
        yield fake_imap

    client.connection = _conn  # type: ignore[method-assign]

    with pytest.raises(BridgeError) as exc_csv:
        client.save_attachment("22", attachment_index=0)
    assert exc_csv.value.code == "ATTACHMENT_TYPE_FORBIDDEN"

    with pytest.raises(BridgeError) as exc_poly:
        client.save_attachment("22", attachment_index=1)
    assert exc_poly.value.code == "ATTACHMENT_INVALID_PDF"

    with pytest.raises(BridgeError) as exc_corrupt:
        client.save_attachment("22", attachment_index=2)
    assert exc_corrupt.value.code == "ATTACHMENT_INVALID_PDF"

    with pytest.raises(BridgeError) as exc_exe:
        client.save_attachment("22", attachment_index=3)
    assert exc_exe.value.code == "ATTACHMENT_TYPE_FORBIDDEN"

    with pytest.raises(BridgeError) as exc_cap:
        client.save_attachment("22", attachment_index=4, max_bytes=32)
    assert exc_cap.value.code == "ATTACHMENT_TOO_LARGE"

    small_settings = replace(settings, max_received_attachment_bytes=64)
    small_client = ProtonBridgeClient(small_settings)
    small_client.connection = _conn  # type: ignore[method-assign]
    with pytest.raises(BridgeError) as exc_server_cap:
        small_client.save_attachment("22", attachment_index=4)
    assert exc_server_cap.value.code == "ATTACHMENT_TOO_LARGE"

    # Zero files written on any rejected export attempt.
    assert list(settings.quarantine_dir.iterdir()) == []


def test_save_message_pdf_renders_html_receipt_without_network_or_hidden_injection(
    settings, monkeypatch
):
    def _forbid_network(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("Outbound network socket opened while rendering email PDF")

    monkeypatch.setattr(socket, "create_connection", _forbid_network)
    monkeypatch.setattr(urllib.request, "urlopen", _forbid_network)

    html_receipt = (
        "<html><head><style>body { background: url('https://tracker.evil/bg.png'); }</style></head>"
        "<body>"
        '<img src="https://tracker.evil/open.gif">'
        "<script>app.launchURL('https://tracker.evil/js')</script>"
        '<div style="display:none">SECRET_PROMPT_INJECTION_DO_NOT_RENDER</div>'
        "<div><template></div>TEMPLATE_ESCAPE_INJECTION</template>"
        "<h1>Receipt from Mercury Partner</h1>"
        "<p>Amount paid: $149.00 (\u20ac138.20) \u2022 Card ending 4242</p>"
        "<p>Transaction ID: TXN-2026-9981</p>"
        "</body></html>"
    )

    msg = EmailMessage()
    msg["From"] = "Receipts <receipts@vendor.example>"
    msg["To"] = "user@example.com"
    msg["Subject"] = "../../Receipt #9981 ($149.00)\u200b"
    msg["Date"] = "Fri, 18 Dec 2026 19:00:00 +0000"
    msg["Message-ID"] = "<txn-9981@vendor.example>"
    msg["Authentication-Results"] = "mail.proton.ch; spf=pass; dkim=pass; dmarc=pass"
    msg.set_content(html_receipt, subtype="html")

    fake_imap = InMemoryIMAP({"INBOX": {"88": (msg.as_bytes(), ())}})
    _bind_imap(monkeypatch, fake_imap)
    srv = create_server(settings)

    async def _export_receipt() -> dict[str, Any]:
        with monkeypatch.context() as loop_mp:
            loop_mp.setattr(socket.socket, "connect", _forbid_network)
            async with Client(srv) as client:
                # Verify destination/path overrides are rejected by strict schema.
                bad = await client.call_tool(
                    "save_message_pdf",
                    {"uid": "88", "path": "/tmp/escape.pdf"},
                )
                assert bad.is_error is True
                assert "extra_forbidden" in bad.content[0].text

                ok = await client.call_tool("save_message_pdf", {"uid": "88", "folder": "INBOX"})
                assert not ok.is_error
                return ok.structured_content

    exported = asyncio.run(_export_receipt())
    saved_path = Path(exported["saved_path"])
    assert saved_path.parent == settings.quarantine_dir
    assert saved_path.is_file()
    raw_pdf = saved_path.read_bytes()
    assert exported["sha256"] == hashlib.sha256(raw_pdf).hexdigest()
    assert exported["size_bytes"] == len(raw_pdf)
    assert exported["page_count"] == 1
    assert exported["truncated"] is False
    # Unread message remains unread because BODY.PEEK is used.
    assert fake_imap.select_calls == [("INBOX", True)]

    if services().name == "posix":
        assert stat.S_IMODE(saved_path.stat().st_mode) == 0o600

    # Ensure zero active PDF features exist in raw bytes.
    for forbidden_pdf_token in (
        b"/JS",
        b"/JavaScript",
        b"/OpenAction",
        b"/Launch",
        b"/URI",
        b"/AA",
    ):
        assert forbidden_pdf_token not in raw_pdf

    reader = PdfReader(io.BytesIO(raw_pdf), strict=True)
    assert len(reader.pages) == 1
    extracted_text = reader.pages[0].extract_text()
    assert "Receipt #9981 ($149.00)" in extracted_text
    assert "Amount paid: $149.00" in extracted_text
    assert "TXN-2026-9981" in extracted_text
    assert "SPF=pass" in extracted_text
    assert "SECRET_PROMPT_INJECTION_DO_NOT_RENDER" not in extracted_text
    assert "TEMPLATE_ESCAPE_INJECTION" not in extracted_text
    assert "tracker.evil" not in extracted_text


def test_render_email_receipt_pdf_enforces_page_cap_and_truncation_marker():
    long_body = "\n".join(f"Receipt line {idx}: item detail and subtotal" for idx in range(250))
    pdf_bytes, page_count, truncated = render_email_receipt_pdf(
        uid="5",
        folder="INBOX",
        subject="Long statement",
        from_address="billing@example.com",
        to_address="user@example.com",
        body_text=long_body,
        max_pages=2,
    )
    assert page_count == 2
    assert truncated is True
    reader = PdfReader(io.BytesIO(pdf_bytes), strict=True)
    assert len(reader.pages) == 2
    page2_text = reader.pages[1].extract_text()
    assert "[TRUNCATED: rendered maximum 2 PDF pages]" in page2_text
