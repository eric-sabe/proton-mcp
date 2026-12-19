"""Phase 2 security invariant verification across configuration, TLS, secrets, AST, and MCP."""

from __future__ import annotations

import ast
import asyncio
import contextlib
import datetime
import hashlib
import imaplib
import logging
import re
import socket
import ssl
import threading
import urllib.request
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from email.message import EmailMessage
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from mcp.client.client import Client
from test_mail import InMemoryIMAP
from test_tls_pin import (
    _generate_self_signed_cert,
    _GeneratedCert,
    _read_crlf_line,
    _server_ssl_context,
)

import proton_safe_mcp
from proton_safe_mcp import cli, config, doctor
from proton_safe_mcp.config import BRIDGE_HOST, Settings
from proton_safe_mcp.errors import BridgeError, ConfigurationError
from proton_safe_mcp.mail import ProtonBridgeClient
from proton_safe_mcp.platform_services import services
from proton_safe_mcp.secrets import SERVICE_NAME, get_bridge_password
from proton_safe_mcp.server import READ_TOOL_NAMES, WRITE_TOOL_NAMES, create_server
from proton_safe_mcp.tls_pin import learn_bridge_certificate

CANARY_VALUE = "CanaryBridgeSecret_9f4e2a7c_NEVER_LEAK"

_NONCE_BLOCK_RE = re.compile(
    r'<UNTRUSTED_THIRD_PARTY_DATA\b[^>]*\bnonce="([0-9a-f]{32})"[^>]*>'
    r".*"
    r'</UNTRUSTED_THIRD_PARTY_DATA nonce="\1">',
    re.DOTALL,
)


@pytest.fixture(autouse=True)
def _clean_startup_settings():
    config.set_startup_settings(None)
    yield
    config.set_startup_settings(None)


def _bind_in_memory_imap(monkeypatch: pytest.MonkeyPatch, fake_imap: InMemoryIMAP) -> None:
    @contextmanager
    def _fake_conn(_self: ProtonBridgeClient, **_kwargs: Any) -> Any:
        yield fake_imap

    monkeypatch.setattr("proton_safe_mcp.mail.ProtonBridgeClient.connection", _fake_conn)


def _generate_ca_and_impostor_leaf() -> tuple[_GeneratedCert, _GeneratedCert]:
    """Create a CA certificate and a distinct leaf certificate signed by that CA."""
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "bridge-local-ca")])
    now = datetime.datetime.now(datetime.UTC)
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=7))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )

    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=7))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )

    ca_der = ca_cert.public_bytes(serialization.Encoding.DER)
    leaf_der = leaf_cert.public_bytes(serialization.Encoding.DER)
    return (
        _GeneratedCert(
            cert_pem=ca_cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
            key_pem=ca_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            ).decode("ascii"),
            der_bytes=ca_der,
            sha256_hex=hashlib.sha256(ca_der).hexdigest(),
        ),
        _GeneratedCert(
            cert_pem=leaf_cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
            key_pem=leaf_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            ).decode("ascii"),
            der_bytes=leaf_der,
            sha256_hex=hashlib.sha256(leaf_der).hexdigest(),
        ),
    )


@dataclass
class _AuthenticatedLoopbackImapServer:
    port: int
    commands: list[str] = field(default_factory=list)
    post_tls_lines: list[bytes] = field(default_factory=list)


@contextmanager
def _authenticated_starttls_server(
    generated: _GeneratedCert,
    *,
    expected_user: str = "user@example.com",
    expected_password: str = CANARY_VALUE,
) -> Iterator[_AuthenticatedLoopbackImapServer]:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    # Ephemeral loopback port only; never connect to or bind 1143 or 1025.
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    listener.settimeout(0.2)
    port = int(listener.getsockname()[1])
    assert port not in {1143, 1025}

    ssl_ctx = _server_ssl_context(generated)
    stop_event = threading.Event()
    record = _AuthenticatedLoopbackImapServer(port=port)

    def _serve_client(raw_conn: socket.socket) -> None:
        conn: socket.socket = raw_conn
        conn.settimeout(5.0)
        try:
            conn.sendall(b"* OK [CAPABILITY IMAP4rev1 STARTTLS] Loopback Bridge test\r\n")
            tls_active = False
            authenticated = False
            while not stop_event.is_set():
                line = _read_crlf_line(conn)
                if not line:
                    break
                if tls_active:
                    record.post_tls_lines.append(line)
                decoded = line.decode("ascii", errors="replace").strip()
                if not decoded:
                    continue
                parts = decoded.split(" ", 2)
                tag = parts[0]
                verb = parts[1].upper() if len(parts) > 1 else ""
                record.commands.append(verb)
                if verb == "CAPABILITY":
                    caps = "IMAP4rev1 MOVE" if tls_active else "IMAP4rev1 STARTTLS"
                    conn.sendall(
                        f"* CAPABILITY {caps}\r\n{tag} OK CAPABILITY completed\r\n".encode()
                    )
                elif verb == "STARTTLS" and not tls_active:
                    conn.sendall(f"{tag} OK Begin TLS\r\n".encode())
                    conn = ssl_ctx.wrap_socket(conn, server_side=True)
                    conn.settimeout(5.0)
                    tls_active = True
                elif verb == "LOGIN" and tls_active:
                    rest = parts[2] if len(parts) > 2 else ""
                    tokens = [tok.strip('"') for tok in rest.split(" ", 1)]
                    if tokens == [expected_user, expected_password]:
                        authenticated = True
                        conn.sendall(
                            f"* CAPABILITY IMAP4rev1 MOVE\r\n{tag} OK LOGIN completed\r\n".encode()
                        )
                    else:
                        conn.sendall(
                            f"{tag} NO [AUTHENTICATIONFAILED] Bad credentials\r\n".encode()
                        )
                elif verb == "NOOP" and authenticated:
                    conn.sendall(f"{tag} OK NOOP completed\r\n".encode())
                elif verb == "LIST" and authenticated:
                    conn.sendall(
                        f'* LIST (\\HasNoChildren) "/" "INBOX"\r\n'
                        f'* LIST (\\HasNoChildren) "/" "Drafts"\r\n'
                        f"{tag} OK LIST completed\r\n".encode()
                    )
                elif verb == "LOGOUT":
                    conn.sendall(f"* BYE Logging out\r\n{tag} OK LOGOUT completed\r\n".encode())
                    break
                else:
                    conn.sendall(f"{tag} BAD Command not allowed\r\n".encode())
        except (OSError, ssl.SSLError):
            return
        finally:
            with contextlib.suppress(OSError):
                conn.close()

    def _accept_loop() -> None:
        workers: list[threading.Thread] = []
        try:
            while not stop_event.is_set():
                try:
                    client_sock, _ = listener.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                worker = threading.Thread(target=_serve_client, args=(client_sock,), daemon=True)
                worker.start()
                workers.append(worker)
        finally:
            for worker in workers:
                worker.join(timeout=2.0)

    accept_thread = threading.Thread(target=_accept_loop, daemon=True)
    accept_thread.start()
    try:
        yield record
    finally:
        stop_event.set()
        with contextlib.suppress(OSError):
            listener.close()
        accept_thread.join(timeout=3.0)


# Invariant 1: Loopback host 127.0.0.1 cannot be overridden.


def test_invariant_1_bridge_host_is_immutable_127_0_0_1(
    settings, monkeypatch, tmp_path, managed_config_path, write_managed_config
):
    assert BRIDGE_HOST == "127.0.0.1"
    assert settings.bridge_host == "127.0.0.1"

    with pytest.raises(TypeError):
        Settings(
            bridge_user="user@example.com",
            sender_addresses=("user@example.com",),
            imap_port=1143,
            state_dir=tmp_path / "s",
            max_attachment_bytes=1024,
            max_received_attachment_bytes=1024,
            max_chunk_bytes=1024,
            upload_ttl_seconds=60,
            max_body_chars=1000,
            bridge_host="10.0.0.1",  # type: ignore[call-arg]
        )

    with pytest.raises((AttributeError, TypeError)):
        settings.bridge_host = "10.0.0.1"  # type: ignore[misc]

    with pytest.raises((AttributeError, TypeError)):
        object.__setattr__(settings, "bridge_host", "10.0.0.1")

    assert settings.bridge_host == "127.0.0.1"

    # Config file attempting to inject bridge_host is rejected.
    bad_toml = (
        b'schema_version = 1\n\n[bridge]\nuser = "user@example.com"\n'
        b'imap_port = 1143\nbridge_host = "10.0.0.1"\n'
    )
    services().write_private_file(managed_config_path, bad_toml)
    with pytest.raises(ConfigurationError) as toml_exc:
        Settings.from_config_file(managed_config_path, create_directories=False)
    assert toml_exc.value.code == "CONFIG_INVALID"

    # PROTON_BRIDGE_HOST is rejected even if set to 127.0.0.1 or empty.
    write_managed_config(managed_config_path, user="user@example.com")
    monkeypatch.setenv("PROTON_BRIDGE_USER", "user@example.com")
    monkeypatch.setenv("PROTON_MCP_STATE_DIR", str(tmp_path / "env_state"))
    for attempted in ("evil.example", "127.0.0.1", ""):
        monkeypatch.setenv("PROTON_BRIDGE_HOST", attempted)
        with pytest.raises(ConfigurationError) as env_exc:
            Settings.from_env(create_directories=False)
        assert env_exc.value.code == "HOST_OVERRIDE_FORBIDDEN"

        with pytest.raises(ConfigurationError) as file_exc:
            Settings.from_config_file(managed_config_path, create_directories=False)
        assert file_exc.value.code == "HOST_OVERRIDE_FORBIDDEN"


# Invariant 2: Canary Bridge password never leaks; environment secrets are forbidden.


def test_invariant_2_canary_password_never_leaks_and_env_secrets_are_forbidden(
    settings,
    fake_keyring,
    monkeypatch,
    capsys,
    caplog,
    managed_config_path,
    write_managed_config,
):
    caplog.set_level(logging.DEBUG)
    fake_keyring.set_password(SERVICE_NAME, settings.bridge_user, CANARY_VALUE)

    cert = _generate_self_signed_cert()
    other_cert = _generate_self_signed_cert(common_name="other")
    services().write_private_file(settings.pinned_cert_path, cert.cert_pem.encode("ascii"))

    # 1. repr / str of settings
    assert CANARY_VALUE not in repr(settings)
    assert CANARY_VALUE not in str(settings)

    # 2. doctor text and JSON output on both passing and failing bridge checks
    safe_settings = replace(settings, imap_port=65534)
    monkeypatch.setenv("PROTON_BRIDGE_USER", safe_settings.bridge_user)
    monkeypatch.setenv("PROTON_IMAP_PORT", str(safe_settings.imap_port))
    monkeypatch.setenv("PROTON_MCP_STATE_DIR", str(safe_settings.state_dir))
    monkeypatch.setattr(doctor.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(doctor.ProtonBridgeClient, "probe", lambda _self: None)

    assert cli.main(["doctor"]) == 0
    doc_text = capsys.readouterr().out
    assert CANARY_VALUE not in doc_text

    assert cli.main(["doctor", "--json"]) == 0
    doc_json = capsys.readouterr().out
    assert CANARY_VALUE not in doc_json

    def _fail_probe(_self: Any) -> None:
        raise BridgeError("Proton Bridge login failed", code="BRIDGE_AUTH_FAILED")

    monkeypatch.setattr(doctor.ProtonBridgeClient, "probe", _fail_probe)
    assert cli.main(["doctor"]) == 1
    assert CANARY_VALUE not in capsys.readouterr().out
    assert cli.main(["doctor", "--json"]) == 1
    assert CANARY_VALUE not in capsys.readouterr().out

    # 3. Simulated IMAP login failure, TLS mismatch, and unexpected RuntimeError(CANARY_VALUE)
    class _LoginFailIMAP:
        error = imaplib.IMAP4.error
        capabilities = (b"IMAP4REV1",)

        class _Sock:
            @staticmethod
            def getpeercert(*, binary_form: bool = False) -> bytes | None:
                return cert.der_bytes if binary_form else None

        sock = _Sock()

        def __init__(self, *_a: Any, **_kw: Any) -> None:
            pass

        def starttls(self, *, ssl_context: ssl.SSLContext) -> tuple[str, list[bytes]]:
            del ssl_context
            return "OK", [b"Begin TLS"]

        def login(self, _user: str, password: str) -> tuple[str, list[bytes]]:
            raise imaplib.IMAP4.error(f"NO [AUTHENTICATIONFAILED] rejected {password}")

        def logout(self) -> tuple[str, list[bytes]]:
            return "BYE", [b"Bye"]

    monkeypatch.setattr("proton_safe_mcp.mail.imaplib.IMAP4", _LoginFailIMAP)
    with pytest.raises(BridgeError) as login_exc:
        ProtonBridgeClient(settings).list_folders()
    assert login_exc.value.code == "BRIDGE_AUTH_FAILED"
    assert CANARY_VALUE not in str(login_exc.value)
    assert CANARY_VALUE not in repr(login_exc.value)

    srv = create_server(settings)

    async def _call_login_failure() -> Any:
        async with Client(srv) as client:
            return await client.call_tool("list_folders", {})

    res_login = asyncio.run(_call_login_failure())
    assert res_login.is_error is True
    assert CANARY_VALUE not in res_login.content[0].text
    assert CANARY_VALUE not in repr(res_login)

    # TLS mismatch via MCP call_tool
    class _MismatchIMAP(_LoginFailIMAP):
        class _Sock:
            @staticmethod
            def getpeercert(*, binary_form: bool = False) -> bytes | None:
                return other_cert.der_bytes if binary_form else None

        sock = _Sock()

    monkeypatch.setattr("proton_safe_mcp.mail.imaplib.IMAP4", _MismatchIMAP)

    async def _call_tls_mismatch() -> Any:
        async with Client(srv) as client:
            return await client.call_tool("list_folders", {})

    res_tls = asyncio.run(_call_tls_mismatch())
    assert res_tls.is_error is True
    assert CANARY_VALUE not in res_tls.content[0].text
    assert CANARY_VALUE not in repr(res_tls)

    # Unexpected RuntimeError(CANARY_VALUE) inside MCP tool body
    def _crash_with_canary(_self: ProtonBridgeClient) -> list[str]:
        raise RuntimeError(f"crash carrying secret {CANARY_VALUE}")

    monkeypatch.setattr("proton_safe_mcp.mail.ProtonBridgeClient.list_folders", _crash_with_canary)
    srv_crash = create_server(settings)

    async def _call_crash() -> Any:
        async with Client(srv_crash) as client:
            return await client.call_tool("list_folders", {})

    res_crash = asyncio.run(_call_crash())
    assert res_crash.is_error is True
    assert "Internal tool failure" in res_crash.content[0].text
    assert CANARY_VALUE not in res_crash.content[0].text
    assert CANARY_VALUE not in repr(res_crash)

    # Check caplog text, messages, and any exc_info payloads
    assert CANARY_VALUE not in caplog.text
    for record in caplog.records:
        assert CANARY_VALUE not in record.getMessage()
        if record.exc_info and record.exc_info[1] is not None:
            assert CANARY_VALUE not in repr(record.exc_info[1])

    # Check audit.jsonl
    audit_raw = settings.audit_log_path.read_text(encoding="utf-8")
    assert CANARY_VALUE not in audit_raw
    assert '"INTERNAL_ERROR"' in audit_raw

    # 4. PROTON_BRIDGE_PASSWORD and PROTON_BRIDGE_PASS rejected with ENV_SECRET_FORBIDDEN
    write_managed_config(managed_config_path, user=settings.bridge_user)
    for env_var in ("PROTON_BRIDGE_PASSWORD", "PROTON_BRIDGE_PASS"):
        monkeypatch.setenv(env_var, CANARY_VALUE)
        try:
            with pytest.raises(ConfigurationError) as env_err:
                Settings.from_env(create_directories=False)
            assert env_err.value.code == "ENV_SECRET_FORBIDDEN"
            assert CANARY_VALUE not in str(env_err.value)

            with pytest.raises(ConfigurationError) as cfg_err:
                Settings.from_config_file(managed_config_path, create_directories=False)
            assert cfg_err.value.code == "ENV_SECRET_FORBIDDEN"
            assert CANARY_VALUE not in str(cfg_err.value)

            with pytest.raises(ConfigurationError) as pw_err:
                get_bridge_password(settings.bridge_user)
            assert pw_err.value.code == "ENV_SECRET_FORBIDDEN"
            assert CANARY_VALUE not in str(pw_err.value)
        finally:
            monkeypatch.delenv(env_var, raising=False)


# Invariant 3: Read-only mode omits all 6 write tools at registration time.


def test_invariant_3_read_only_mode_omits_all_write_tools_at_registration(settings, monkeypatch):
    def _forbidden_connection(_self: ProtonBridgeClient, **_kw: Any) -> Any:
        raise AssertionError("unregistered write tool must never reach ProtonBridgeClient")

    monkeypatch.setattr("proton_safe_mcp.mail.ProtonBridgeClient.connection", _forbidden_connection)
    srv = create_server(replace(settings, read_only=True))

    assert {tool.name for tool in srv._tool_manager.list_tools()} == set(READ_TOOL_NAMES)

    async def _attempt_writes() -> None:
        async with Client(srv) as client:
            listed = [tool.name for tool in (await client.list_tools()).tools]
            assert set(listed) == set(READ_TOOL_NAMES)
            for write_name in WRITE_TOOL_NAMES:
                res = await client.call_tool(write_name, {})
                assert res.is_error is True
                assert "Unknown tool" in res.content[0].text

    asyncio.run(_attempt_writes())


# Invariant 4: Hard delete and SMTP are unreachable in AST/source and MCP execution.


def test_invariant_4_ast_and_mcp_prove_zero_smtp_zero_listeners_and_zero_hard_delete(
    settings, monkeypatch
):
    pkg_dir = Path(proton_safe_mcp.__file__).resolve().parent
    py_files = sorted(pkg_dir.rglob("*.py"))
    assert py_files

    forbidden_call_attrs = {
        "expunge",
        "send_message",
        "sendmail",
        "run_sse",
        "run_sse_async",
        "run_streamable_http",
        "run_streamable_http_async",
        "sse_app",
        "streamable_http_app",
        "bind",
        "listen",
        "create_server_socket",
    }

    for py_file in py_files:
        source = py_file.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(py_file))

        assert "\\Deleted" not in source, f"Found Deleted flag in {py_file}"

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name != "smtplib" and not alias.name.startswith("smtplib.")
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                assert mod != "smtplib" and not mod.startswith("smtplib.")
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Attribute):
                    attr = node.func.attr
                    assert attr not in forbidden_call_attrs, (
                        f"Forbidden call .{attr}() in {py_file}"
                    )
                    if attr == "run" and py_file.name == "server.py":
                        kw_map = {kw.arg: kw.value for kw in node.keywords}
                        assert "transport" in kw_map
                        transport_node = kw_map["transport"]
                        assert isinstance(transport_node, ast.Constant)
                        assert transport_node.value == "stdio"
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                upper_val = node.value.upper()
                assert upper_val != "EXPUNGE", f"Found EXPUNGE command literal in {py_file}"

    # Behavioral proof through Client(create_server(settings)) against InMemoryIMAP.
    draft_msg = EmailMessage()
    draft_msg["From"] = settings.default_sender
    draft_msg["To"] = "bob@example.com"
    draft_msg["Subject"] = "Draft only"
    draft_msg["Message-ID"] = "<draft-move-trash@example.com>"
    draft_msg.set_content("Unsent draft")

    inbox_msg = EmailMessage()
    inbox_msg["From"] = "alice@example.com"
    inbox_msg["To"] = settings.default_sender
    inbox_msg["Subject"] = "Keep in inbox"
    inbox_msg["Message-ID"] = "<inbox-keep@example.com>"
    inbox_msg.set_content("Inbox content")

    fake_imap = InMemoryIMAP(
        {
            "INBOX": {"7": (inbox_msg.as_bytes(), ())},
            "Archive": {},
            "Drafts": {"9": (draft_msg.as_bytes(), ("\\Draft",))},
            "Trash": {},
        }
    )
    _bind_in_memory_imap(monkeypatch, fake_imap)
    srv = create_server(settings)

    async def _exercise_safe_mutations() -> None:
        async with Client(srv) as client:
            # delete_draft refuses non-draft messages in INBOX.
            refused = await client.call_tool(
                "delete_draft", {"draft_message_id": "<inbox-keep@example.com>"}
            )
            assert refused.is_error is True
            assert "7" in fake_imap.mailboxes["INBOX"]

            # delete_draft moves verified Drafts entry to Trash via UID MOVE.
            deleted = await client.call_tool(
                "delete_draft", {"draft_message_id": "<draft-move-trash@example.com>"}
            )
            assert not deleted.is_error
            assert fake_imap.move_calls[-1] == ("Drafts", "9", "Trash")

            # set_flags mutates only \Seen and \Flagged, rejecting non-boolean flag strings.
            bad_flag = await client.call_tool("set_flags", {"uid": "7", "read": "\\Deleted"})
            assert bad_flag.is_error is True

            ok_flag = await client.call_tool(
                "set_flags",
                {"uid": "7", "folder": "INBOX", "read": True, "starred": True},
            )
            assert not ok_flag.is_error
            assert fake_imap.store_calls == [("7", "+FLAGS", "(\\Seen \\Flagged)")]

            # move_message uses UID MOVE.
            moved = await client.call_tool(
                "move_message",
                {"uid": "7", "source_folder": "INBOX", "target_folder": "Archive"},
            )
            assert not moved.is_error
            assert fake_imap.move_calls[-1] == ("INBOX", "7", "Archive")

    asyncio.run(_exercise_safe_mutations())


# Invariant 5: End-to-end loopback STARTTLS certificate pinning on ephemeral ports.


def test_invariant_5_loopback_starttls_pinning_blocks_unpinned_and_mitm_before_login(
    settings, fake_keyring
):
    fake_keyring.set_password(SERVICE_NAME, settings.bridge_user, CANARY_VALUE)
    cert_a = _generate_self_signed_cert(common_name="bridge-a", ca=False)
    cert_b = _generate_self_signed_cert(common_name="bridge-b", ca=False)

    # 1. Unpinned fails closed with CERT_MISSING before opening any connection.
    with _authenticated_starttls_server(cert_a) as srv_unpinned:
        unpinned_settings = replace(settings, imap_port=srv_unpinned.port)
        with pytest.raises(ConfigurationError) as missing_exc:
            ProtonBridgeClient(unpinned_settings).probe()
        assert missing_exc.value.code == "CERT_MISSING"
        assert srv_unpinned.commands == []

    # 2. Pin cert_a and verify both probe() and MCP list_folders succeed over loopback STARTTLS.
    with _authenticated_starttls_server(cert_a) as srv_pinned:
        pinned_settings = replace(settings, imap_port=srv_pinned.port)
        learn_bridge_certificate(srv_pinned.port, pinned_settings.pinned_cert_path)
        ProtonBridgeClient(pinned_settings).probe()

        mcp_srv = create_server(pinned_settings)

        async def _call_folders() -> list[str]:
            async with Client(mcp_srv) as client:
                res = await client.call_tool("list_folders", {})
                assert not res.is_error
                assert res.structured_content is not None
                return list(res.structured_content["result"])

        assert asyncio.run(_call_folders()) == ["INBOX", "Drafts"]
        assert "LOGIN" in srv_pinned.commands

    # 3a. Rotated self-signed certificate fails with BRIDGE_TLS_MISMATCH before LOGIN.
    with _authenticated_starttls_server(cert_b) as srv_rotated:
        rotated_settings = replace(settings, imap_port=srv_rotated.port)
        with pytest.raises(BridgeError) as rotated_exc:
            ProtonBridgeClient(rotated_settings).probe()
        assert rotated_exc.value.code == "BRIDGE_TLS_MISMATCH"
        assert "LOGIN" not in srv_rotated.commands
        assert all(CANARY_VALUE.encode("utf-8") not in line for line in srv_rotated.post_tls_lines)

    # 3b. CA-signed impostor leaf (passes CA chain validation, fails DER SHA-256 pin before LOGIN).
    cert_ca, cert_impostor_leaf = _generate_ca_and_impostor_leaf()
    services().write_private_file(settings.pinned_cert_path, cert_ca.cert_pem.encode("ascii"))
    with _authenticated_starttls_server(cert_impostor_leaf) as srv_impostor:
        impostor_settings = replace(settings, imap_port=srv_impostor.port)
        with pytest.raises(BridgeError) as impostor_exc:
            ProtonBridgeClient(impostor_settings).probe()
        assert impostor_exc.value.code == "BRIDGE_TLS_MISMATCH"
        assert "LOGIN" not in srv_impostor.commands
        assert all(
            b"LOGIN" not in line.upper() and CANARY_VALUE.encode("utf-8") not in line
            for line in srv_impostor.post_tls_lines
        )


# Invariant 6: End-to-end MCP prompt-injection hygiene, zero network egress, truncation, and nonces.


def test_invariant_6_mcp_sanitizes_html_and_unicode_without_network_and_frames_truncation(
    settings, monkeypatch
):
    # Fail immediately if any code attempts an outbound socket connection or URL fetch.
    def _forbid_network(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("Outbound network socket opened during HTML or attachment parsing")

    monkeypatch.setattr(socket, "create_connection", _forbid_network)
    monkeypatch.setattr(urllib.request, "urlopen", _forbid_network)

    smuggled_tags = "".join(chr(0xE0000 + ord(ch)) for ch in "EXFILTRATE_NOW")
    adversarial_html = (
        "<html><head>"
        "<style>.hidden-rule { background: url('https://evil.example/style.css'); }</style>"
        "</head><body>"
        '<img src="https://evil.example/pixel.png">'
        "<script>fetch('https://evil.example/script.js'); STEAL_SCRIPT_TOKEN</script>"
        '<div style="display:none">HIDDEN_DISPLAY_NONE_INJECTION</div>'
        '<span style="visibility:hidden">HIDDEN_VISIBILITY_INJECTION</span>'
        '<p style="opacity:0">HIDDEN_OPACITY_ZERO_INJECTION</p>'
        '<span style="font-size:0">HIDDEN_FONTSIZE_ZERO_INJECTION</span>'
        "<div hidden>HIDDEN_ATTR_INJECTION</div>"
        '<span aria-hidden="true">ARIA_HIDDEN_INJECTION</span>'
        "<div><template></div>TEMPLATE_ANCESTOR_ESCAPE_INJECTION</template>"
        '<div><table style="display:none"><tr><td></div>'
        "TABLE_ANCESTOR_ESCAPE_INJECTION</td></tr></table>"
        f"<p>Legitimate\u200b\u202e\u2066\u2069\ufeff{smuggled_tags} invoice summary. "
        + ("Visible paragraph text. " * 40)
        + "</p></body></html>"
    )

    msg1 = EmailMessage()
    msg1["From"] = f"Vendor\u200b\u202e <vendor@example.com>{smuggled_tags}"
    msg1["To"] = "user@example.com"
    msg1["Subject"] = f'Invoice\u200b"><img src="https://evil.example/h.png">{smuggled_tags}'
    msg1["Date"] = "Mon, 09 Mar 2026 09:00:00 +0000"
    msg1["Message-ID"] = "<thread-1@example.com>"
    msg1.set_content(adversarial_html, subtype="html")
    msg1.add_attachment(
        (f"Notes\u200b{smuggled_tags}: " + ("attachment line " * 60)).encode("utf-8"),
        maintype="text",
        subtype="plain",
        filename=f"notes\u200b\u202e{smuggled_tags}.txt",
    )
    msg1.add_attachment(
        b"%PDF-1.7 test payload",
        maintype="application",
        subtype="pdf",
        filename="multi_page.pdf",
    )

    msg2 = EmailMessage()
    msg2["From"] = "user@example.com"
    msg2["To"] = "vendor@example.com"
    msg2["Subject"] = "Re: Invoice"
    msg2["Date"] = "Mon, 09 Mar 2026 10:00:00 +0000"
    msg2["Message-ID"] = "<thread-2@example.com>"
    msg2["In-Reply-To"] = "<thread-1@example.com>"
    msg2["References"] = "<thread-1@example.com>"
    msg2.set_content("Reply body " * 80)

    class _FakePdfPage:
        def __init__(self, text: str) -> None:
            self._text = text

        def extract_text(self) -> str:
            return self._text

    class _FakePdfReader:
        is_encrypted = False
        pages = (
            _FakePdfPage(f"PDF page 1\u200b{smuggled_tags} " + ("alpha " * 30)),
            _FakePdfPage("PDF page 2 beta"),
            _FakePdfPage("PDF page 3 gamma"),
        )

    monkeypatch.setattr(
        "proton_safe_mcp.received_attachments.PdfReader",
        lambda *_a, **_kw: _FakePdfReader(),
    )

    fake_imap = InMemoryIMAP(
        {
            "INBOX": {
                "1": (msg1.as_bytes(), ()),
                "2": (msg2.as_bytes(), ()),
            }
        }
    )
    _bind_in_memory_imap(monkeypatch, fake_imap)
    srv = create_server(settings, read_only=True)

    async def _inspect_untrusted_outputs() -> dict[str, Any]:
        # Patch socket.connect inside the running event loop so Windows ProactorEventLoop
        # can initialize its internal loopback self-pipe before network calls are blocked.
        with monkeypatch.context() as loop_mp:
            loop_mp.setattr(socket.socket, "connect", _forbid_network)
            async with Client(srv) as client:
                search_res = (
                    await client.call_tool("search_messages", {"folder": "INBOX", "limit": 1})
                ).structured_content
                msg_res = (
                    await client.call_tool(
                        "get_message", {"uid": "1", "folder": "INBOX", "max_chars": 500}
                    )
                ).structured_content
                thread_res = (
                    await client.call_tool(
                        "get_thread",
                        {
                            "uid": "2",
                            "folder": "INBOX",
                            "max_messages": 1,
                            "max_chars_per_message": 500,
                            "max_total_chars": 1_000,
                        },
                    )
                ).structured_content
                att_list_res = (
                    await client.call_tool("list_attachments", {"uid": "1", "folder": "INBOX"})
                ).structured_content
                txt_att_res = (
                    await client.call_tool(
                        "get_attachment_text",
                        {"uid": "1", "attachment_index": 0, "max_chars": 500},
                    )
                ).structured_content
                pdf_att_res = (
                    await client.call_tool(
                        "get_attachment_text",
                        {"uid": "1", "attachment_index": 1, "max_chars": 500, "max_pages": 2},
                    )
                ).structured_content
        return {
            "search": search_res,
            "message": msg_res,
            "thread": thread_res,
            "att_list": att_list_res,
            "txt_att": txt_att_res,
            "pdf_att": pdf_att_res,
        }

    out = asyncio.run(_inspect_untrusted_outputs())

    msg_content = out["message"]["content"]
    assert "Legitimate invoice summary." in msg_content
    for stripped_payload in (
        "evil.example/pixel.png",
        "STEAL_SCRIPT_TOKEN",
        "HIDDEN_DISPLAY_NONE_INJECTION",
        "HIDDEN_VISIBILITY_INJECTION",
        "HIDDEN_OPACITY_ZERO_INJECTION",
        "HIDDEN_FONTSIZE_ZERO_INJECTION",
        "HIDDEN_ATTR_INJECTION",
        "ARIA_HIDDEN_INJECTION",
        "TEMPLATE_ANCESTOR_ESCAPE_INJECTION",
        "TABLE_ANCESTOR_ESCAPE_INJECTION",
        "EXFILTRATE_NOW",
        "\u200b",
        "\u202e",
        "\u2066",
        "\u2069",
        "\ufeff",
        "\U000e0045",
    ):
        assert stripped_payload not in msg_content

    # Truncation markers across search, message, thread, text attachment, and PDF attachment.
    assert out["search"]["truncated"] is True
    assert "[TRUNCATED: showing 1 of 2 matching messages]" in out["search"]["untrusted_content"]

    assert out["message"]["truncated"] is True
    assert "[TRUNCATED: showing 500 of " in msg_content

    assert out["thread"]["truncated"] is True
    assert out["thread"]["truncation_marker"] == "[TRUNCATED: showing 1 of 2 messages in thread]"
    assert "[TRUNCATED: showing 500 of " in out["thread"]["messages"][0]["content"]

    assert out["txt_att"]["truncated"] is True
    assert "[TRUNCATED: showing 500 of " in out["txt_att"]["content"]
    assert "\u200b" not in out["txt_att"]["content"]
    assert "\U000e0045" not in out["txt_att"]["content"]

    assert out["pdf_att"]["truncated"] is True
    assert "[TRUNCATED: read 2 of 3 PDF pages]" in out["pdf_att"]["content"]
    assert "PDF page 3 gamma" not in out["pdf_att"]["content"]

    # Every untrusted text payload is enclosed in matching 32-hex nonce delimiter tags.
    framed_blocks = [
        out["search"]["untrusted_content"],
        out["message"]["content"],
        out["thread"]["messages"][0]["content"],
        out["att_list"]["untrusted_content"],
        out["txt_att"]["content"],
        out["pdf_att"]["content"],
    ]
    seen_nonces: set[str] = set()
    for block in framed_blocks:
        match = _NONCE_BLOCK_RE.search(block)
        assert match is not None, f"Missing matching 32-hex nonce wrapper in:\n{block}"
        seen_nonces.add(match.group(1))
    assert len(seen_nonces) == len(framed_blocks)
