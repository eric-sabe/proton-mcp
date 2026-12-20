"""Trust-on-first-use TLS certificate pinning for loopback Proton Mail Bridge."""

from __future__ import annotations

import contextlib
import errno
import hashlib
import hmac
import imaplib
import ssl
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from .config import BRIDGE_HOST
from .errors import BridgeError, ConfigurationError
from .platform_services import PrivacyError, services

MAX_PINNED_CERT_BYTES: Final[int] = 32_768
_IMAP_ERROR = imaplib.IMAP4.error


@dataclass(frozen=True, slots=True)
class PinnedCertificate:
    """Validated X.509 certificate pinned for loopback Bridge STARTTLS sessions."""

    pem_text: str
    der_bytes: bytes
    sha256_hex: str
    fingerprint: str


def format_fingerprint(der_bytes: bytes) -> str:
    """Format a DER certificate's SHA-256 digest as uppercase colon-separated hex pairs."""
    digest = hashlib.sha256(der_bytes).hexdigest().upper()
    return ":".join(digest[index : index + 2] for index in range(0, len(digest), 2))


def _build_pinned(der_bytes: bytes) -> PinnedCertificate:
    pem_text = ssl.DER_cert_to_PEM_cert(der_bytes)
    sha256_hex = hashlib.sha256(der_bytes).hexdigest()
    return PinnedCertificate(
        pem_text=pem_text,
        der_bytes=der_bytes,
        sha256_hex=sha256_hex,
        fingerprint=format_fingerprint(der_bytes),
    )


def learn_bridge_certificate(
    imap_port: int,
    cert_path: Path,
    *,
    overwrite: bool = False,
    timeout: float = 10.0,
) -> PinnedCertificate:
    """Capture the loopback Bridge STARTTLS certificate without authenticating, and pin it."""
    if not 1 <= imap_port <= 65535:
        raise ConfigurationError("imap_port must be between 1 and 65535", code="CONFIG_INVALID")

    cert_path = Path(cert_path)
    if (cert_path.exists() or cert_path.is_symlink()) and not overwrite:
        raise ConfigurationError(
            "Bridge TLS certificate is already pinned; pass --rotate-cert to replace it",
            code="CERT_ALREADY_PINNED",
        )

    tofu_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tofu_context.minimum_version = ssl.TLSVersion.TLSv1_2
    tofu_context.check_hostname = False
    tofu_context.verify_mode = ssl.CERT_NONE

    client: imaplib.IMAP4 | None = None
    peer_der: bytes | None = None
    try:
        client = imaplib.IMAP4(BRIDGE_HOST, imap_port, timeout=timeout)
        status, _ = client.starttls(ssl_context=tofu_context)
        if status != "OK":
            raise BridgeError("Proton Bridge refused STARTTLS", code="BRIDGE_TLS_FAILED")
        sock = getattr(client, "sock", None)
        getpeercert = getattr(sock, "getpeercert", None)
        raw_cert = getpeercert(binary_form=True) if callable(getpeercert) else None
        if not isinstance(raw_cert, bytes) or not raw_cert:
            raise BridgeError(
                "Proton Bridge did not present a TLS certificate",
                code="BRIDGE_TLS_FAILED",
            )
        peer_der = raw_cert
    except BridgeError:
        raise
    except ssl.SSLError as exc:
        raise BridgeError("Proton Bridge TLS error", code="BRIDGE_TLS_FAILED") from exc
    except _IMAP_ERROR as exc:
        raise BridgeError("Proton Bridge refused STARTTLS", code="BRIDGE_TLS_FAILED") from exc
    except (OSError, UnicodeError) as exc:
        raise BridgeError("Proton Bridge connection failed", code="BRIDGE_UNREACHABLE") from exc
    finally:
        if client is not None:
            with contextlib.suppress(OSError, _IMAP_ERROR):
                client.logout()

    pinned = _build_pinned(peer_der)
    try:
        services().write_private_file(cert_path, pinned.pem_text.encode("ascii"))
    except PrivacyError as exc:
        raise ConfigurationError(
            "Pinned Bridge TLS certificate could not be stored privately.",
            code="CERT_PERMISSIONS",
        ) from exc
    return pinned


def load_pinned_certificate(cert_path: Path) -> PinnedCertificate:
    """Read and validate the privately stored Bridge PEM certificate."""
    cert_path = Path(cert_path)
    try:
        raw = services().read_private_file(cert_path, max_bytes=MAX_PINNED_CERT_BYTES)
    except PrivacyError as exc:
        if exc.code == "CONFIG_MISSING":
            raise ConfigurationError(
                "No pinned Bridge TLS certificate found. Run `proton-safe-mcp setup` first.",
                code="CERT_MISSING",
            ) from exc
        cause = exc.__cause__
        is_symlink_error = isinstance(cause, OSError) and cause.errno == errno.ELOOP
        if exc.code == "CONFIG_PERMISSIONS" or is_symlink_error or cert_path.is_symlink():
            raise ConfigurationError(
                "Pinned Bridge TLS certificate has unsafe permissions or is a symbolic link.",
                code="CERT_PERMISSIONS",
            ) from exc
        raise ConfigurationError(
            "Pinned Bridge TLS certificate file is invalid.",
            code="CERT_INVALID",
        ) from exc

    if len(raw) > MAX_PINNED_CERT_BYTES:
        raise ConfigurationError(
            "Pinned Bridge TLS certificate file exceeds size limit.",
            code="CERT_INVALID",
        )
    try:
        pem_text = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ConfigurationError(
            "Pinned Bridge TLS certificate is not valid ASCII PEM.",
            code="CERT_INVALID",
        ) from exc

    if "-----BEGIN CERTIFICATE-----" not in pem_text:
        raise ConfigurationError(
            "Pinned Bridge TLS certificate is not valid PEM.",
            code="CERT_INVALID",
        )
    try:
        der_bytes = ssl.PEM_cert_to_DER_cert(pem_text)
    except (ValueError, ssl.SSLError) as exc:
        raise ConfigurationError(
            "Pinned Bridge TLS certificate is not valid PEM.",
            code="CERT_INVALID",
        ) from exc
    if not der_bytes:
        raise ConfigurationError(
            "Pinned Bridge TLS certificate contains no DER payload.",
            code="CERT_INVALID",
        )
    return _build_pinned(der_bytes)


def build_pinned_ssl_context(pinned: PinnedCertificate) -> ssl.SSLContext:
    """Build a client TLS context that trusts only the pinned Bridge certificate."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cadata=pinned.pem_text)
    return ctx


def verify_peer_certificate(ssl_sock: Any, pinned: PinnedCertificate) -> None:
    """Confirm the active TLS socket presented the exact SHA-256 fingerprint pinned on disk."""
    getpeercert = getattr(ssl_sock, "getpeercert", None)
    if not callable(getpeercert):
        raise BridgeError("Proton Bridge TLS certificate mismatch", code="BRIDGE_TLS_MISMATCH")
    peer_der = getpeercert(binary_form=True)
    if not isinstance(peer_der, bytes) or not peer_der:
        raise BridgeError("Proton Bridge TLS certificate mismatch", code="BRIDGE_TLS_MISMATCH")
    peer_digest = hashlib.sha256(peer_der).hexdigest()
    if not hmac.compare_digest(peer_digest, pinned.sha256_hex):
        raise BridgeError("Proton Bridge TLS certificate mismatch", code="BRIDGE_TLS_MISMATCH")
