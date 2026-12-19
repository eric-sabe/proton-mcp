"""Loopback STARTTLS certificate pinning tests on ephemeral ports."""

from __future__ import annotations

import contextlib
import datetime
import hashlib
import imaplib
import socket
import ssl
import stat
import tempfile
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from proton_safe_mcp.errors import BridgeError, ConfigurationError
from proton_safe_mcp.platform_services import services
from proton_safe_mcp.tls_pin import (
    build_pinned_ssl_context,
    format_fingerprint,
    learn_bridge_certificate,
    load_pinned_certificate,
    verify_peer_certificate,
)


@dataclass(frozen=True, slots=True)
class _GeneratedCert:
    cert_pem: str
    key_pem: str
    der_bytes: bytes
    sha256_hex: str


def _generate_self_signed_cert(
    common_name: str = "127.0.0.1", *, ca: bool = False
) -> _GeneratedCert:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=7))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=ca,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(key, hashes.SHA256())
    )
    der_bytes = cert.public_bytes(serialization.Encoding.DER)
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ).decode("ascii")
    return _GeneratedCert(
        cert_pem=cert_pem,
        key_pem=key_pem,
        der_bytes=der_bytes,
        sha256_hex=hashlib.sha256(der_bytes).hexdigest(),
    )


def _server_ssl_context(generated: _GeneratedCert) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    with (
        tempfile.NamedTemporaryFile("w", encoding="ascii", suffix=".pem") as cert_file,
        tempfile.NamedTemporaryFile("w", encoding="ascii", suffix=".pem") as key_file,
    ):
        cert_file.write(generated.cert_pem)
        cert_file.flush()
        key_file.write(generated.key_pem)
        key_file.flush()
        ctx.load_cert_chain(certfile=cert_file.name, keyfile=key_file.name)
    return ctx


@dataclass
class _EphemeralImapServer:
    port: int
    commands: list[str] = field(default_factory=list)


def _read_crlf_line(conn: socket.socket) -> bytes:
    buffer = bytearray()
    while not buffer.endswith(b"\n"):
        chunk = conn.recv(1)
        if not chunk:
            break
        buffer.extend(chunk)
    return bytes(buffer)


@contextmanager
def _starttls_imap_server(generated: _GeneratedCert) -> Iterator[_EphemeralImapServer]:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    # Bind strictly to an OS-assigned ephemeral port on loopback; never touch 1143 or 1025.
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    listener.settimeout(0.2)
    port = int(listener.getsockname()[1])
    assert port not in {1143, 1025}

    ssl_ctx = _server_ssl_context(generated)
    stop_event = threading.Event()
    server = _EphemeralImapServer(port=port)

    def handle_client(raw_conn: socket.socket) -> None:
        conn: socket.socket = raw_conn
        conn.settimeout(5.0)
        try:
            conn.sendall(b"* OK [CAPABILITY IMAP4rev1 STARTTLS] Loopback test server\r\n")
            tls_active = False
            while not stop_event.is_set():
                line = _read_crlf_line(conn)
                if not line:
                    break
                decoded = line.decode("ascii", errors="replace").strip()
                if not decoded:
                    continue
                parts = decoded.split(" ", 2)
                tag = parts[0]
                verb = parts[1].upper() if len(parts) > 1 else ""
                server.commands.append(verb)
                if verb == "CAPABILITY":
                    caps = "IMAP4rev1 AUTH=PLAIN" if tls_active else "IMAP4rev1 STARTTLS"
                    reply = f"* CAPABILITY {caps}\r\n{tag} OK CAPABILITY completed\r\n"
                    conn.sendall(reply.encode())
                elif verb == "STARTTLS" and not tls_active:
                    conn.sendall(f"{tag} OK Begin TLS negotiation\r\n".encode())
                    conn = ssl_ctx.wrap_socket(conn, server_side=True)
                    conn.settimeout(5.0)
                    tls_active = True
                elif verb == "NOOP":
                    conn.sendall(f"{tag} OK NOOP completed\r\n".encode())
                elif verb == "LOGOUT":
                    conn.sendall(f"* BYE Logging out\r\n{tag} OK LOGOUT completed\r\n".encode())
                    break
                else:
                    conn.sendall(f"{tag} BAD Unsupported command\r\n".encode())
        except (OSError, ssl.SSLError):
            return
        finally:
            with contextlib.suppress(OSError):
                conn.close()

    def serve_loop() -> None:
        workers: list[threading.Thread] = []
        try:
            while not stop_event.is_set():
                try:
                    client_conn, _ = listener.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                worker = threading.Thread(target=handle_client, args=(client_conn,), daemon=True)
                worker.start()
                workers.append(worker)
        finally:
            for worker in workers:
                worker.join(timeout=2.0)

    accept_thread = threading.Thread(target=serve_loop, daemon=True)
    accept_thread.start()
    try:
        yield server
    finally:
        stop_event.set()
        with contextlib.suppress(OSError):
            listener.close()
        accept_thread.join(timeout=3.0)


def test_tofu_learn_writes_private_pem_and_never_sends_login(tmp_path: Path):
    cert_a = _generate_self_signed_cert(ca=False)
    cert_path = tmp_path / "state" / "bridge_cert.pem"

    with _starttls_imap_server(cert_a) as server:
        pinned = learn_bridge_certificate(server.port, cert_path)

    assert pinned.der_bytes == cert_a.der_bytes
    assert pinned.sha256_hex == cert_a.sha256_hex
    assert pinned.fingerprint == format_fingerprint(cert_a.der_bytes)
    assert len(pinned.fingerprint.split(":")) == 32
    assert "LOGIN" not in server.commands
    assert "STARTTLS" in server.commands
    assert "LOGOUT" in server.commands
    assert cert_path.is_file()
    if services().name == "posix":
        assert stat.S_IMODE(cert_path.stat().st_mode) == 0o600
        assert stat.S_IMODE(cert_path.parent.stat().st_mode) == 0o700


def test_repeat_learn_without_overwrite_refuses_and_overwrite_rotates(tmp_path: Path):
    cert_a = _generate_self_signed_cert(common_name="bridge-a", ca=False)
    cert_b = _generate_self_signed_cert(common_name="bridge-b", ca=False)
    cert_path = tmp_path / "state" / "bridge_cert.pem"

    with _starttls_imap_server(cert_a) as server_a:
        first = learn_bridge_certificate(server_a.port, cert_path)

    with _starttls_imap_server(cert_b) as server_b:
        with pytest.raises(ConfigurationError) as caught:
            learn_bridge_certificate(server_b.port, cert_path, overwrite=False)
        assert caught.value.code == "CERT_ALREADY_PINNED"
        assert load_pinned_certificate(cert_path).sha256_hex == first.sha256_hex

        rotated = learn_bridge_certificate(server_b.port, cert_path, overwrite=True)
        assert rotated.sha256_hex == cert_b.sha256_hex
        assert load_pinned_certificate(cert_path).sha256_hex == cert_b.sha256_hex


@pytest.mark.parametrize("is_ca", [True, False])
def test_pinned_context_and_peer_verification_succeed_for_ca_and_non_ca_certs(
    tmp_path: Path, is_ca: bool
):
    cert_a = _generate_self_signed_cert(ca=is_ca)
    cert_path = tmp_path / "state" / "bridge_cert.pem"

    with _starttls_imap_server(cert_a) as server:
        learn_bridge_certificate(server.port, cert_path)
        loaded = load_pinned_certificate(cert_path)
        ssl_ctx = build_pinned_ssl_context(loaded)

        client = imaplib.IMAP4("127.0.0.1", server.port, timeout=5.0)
        try:
            status, _ = client.starttls(ssl_context=ssl_ctx)
            assert status == "OK"
            verify_peer_certificate(client.sock, loaded)
            noop_status, _ = client.noop()
            assert noop_status == "OK"
        finally:
            with contextlib.suppress(OSError, imaplib.IMAP4.error):
                client.logout()


def test_pinned_connection_fails_closed_when_server_rotates_certificate(tmp_path: Path):
    cert_a = _generate_self_signed_cert(common_name="bridge-a", ca=False)
    cert_b = _generate_self_signed_cert(common_name="bridge-b", ca=False)
    cert_path = tmp_path / "state" / "bridge_cert.pem"

    with _starttls_imap_server(cert_a) as server_a:
        pinned_a = learn_bridge_certificate(server_a.port, cert_path)

    ssl_ctx = build_pinned_ssl_context(pinned_a)
    with _starttls_imap_server(cert_b) as server_b:
        client = imaplib.IMAP4("127.0.0.1", server_b.port, timeout=5.0)
        try:
            with pytest.raises(ssl.SSLError):
                client.starttls(ssl_context=ssl_ctx)
        finally:
            with contextlib.suppress(OSError, imaplib.IMAP4.error):
                client.shutdown()

    class _MismatchedSocket:
        def getpeercert(self, *, binary_form: bool = False) -> bytes | None:
            return cert_b.der_bytes if binary_form else None

    with pytest.raises(BridgeError) as mismatch_exc:
        verify_peer_certificate(_MismatchedSocket(), pinned_a)
    assert mismatch_exc.value.code == "BRIDGE_TLS_MISMATCH"

    class _EmptyCertSocket:
        def getpeercert(self, *, binary_form: bool = False) -> bytes | None:
            del binary_form
            return None

    with pytest.raises(BridgeError) as missing_exc:
        verify_peer_certificate(_EmptyCertSocket(), pinned_a)
    assert missing_exc.value.code == "BRIDGE_TLS_MISMATCH"


def test_load_pinned_certificate_rejects_missing_and_malformed_files(tmp_path: Path):
    missing = tmp_path / "state" / "bridge_cert.pem"
    with pytest.raises(ConfigurationError) as missing_exc:
        load_pinned_certificate(missing)
    assert missing_exc.value.code == "CERT_MISSING"

    malformed = tmp_path / "state" / "malformed.pem"
    services().write_private_file(malformed, b"not-a-pem-certificate\n")
    with pytest.raises(ConfigurationError) as invalid_exc:
        load_pinned_certificate(malformed)
    assert invalid_exc.value.code == "CERT_INVALID"


@pytest.mark.posix_only
def test_load_pinned_certificate_refuses_world_readable_permissions_and_symlinks(tmp_path: Path):
    cert_a = _generate_self_signed_cert(ca=False)
    cert_path = tmp_path / "state" / "bridge_cert.pem"
    services().write_private_file(cert_path, cert_a.cert_pem.encode("ascii"))

    cert_path.chmod(0o644)
    with pytest.raises(ConfigurationError) as perm_exc:
        load_pinned_certificate(cert_path)
    assert perm_exc.value.code == "CERT_PERMISSIONS"
    assert str(cert_path) not in str(perm_exc.value)

    cert_path.chmod(0o600)
    assert load_pinned_certificate(cert_path).sha256_hex == cert_a.sha256_hex

    link_path = tmp_path / "state" / "symlink_cert.pem"
    link_path.symlink_to(cert_path)
    with pytest.raises(ConfigurationError) as link_exc:
        load_pinned_certificate(link_path)
    assert link_exc.value.code == "CERT_PERMISSIONS"
    assert str(link_path) not in str(link_exc.value)
