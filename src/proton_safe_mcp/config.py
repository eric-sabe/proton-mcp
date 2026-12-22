"""Configuration with a small, loopback-only attack surface.

Two sources exist and never mix:

* ``Settings.from_env``: environment-driven configuration that never looks for a managed
  configuration file.
* ``Settings.from_config_file``: TOML configuration where the file is the only source of
  settings and the OS keychain is the only source of the credential.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal

from . import configuration_store
from .addresses import validate_address
from .configuration_store import LIMIT_BOUNDS, StoredConfiguration
from .errors import ConfigurationError
from .platform_services import resolve_state_directory, services

BRIDGE_HOST: Final[str] = "127.0.0.1"
MAX_SENDER_ADDRESSES = 25

ConfigSource = Literal["environment", "file"]


def _reject_forbidden_environment() -> None:
    if "PROTON_BRIDGE_HOST" in os.environ:
        raise ConfigurationError(
            "PROTON_BRIDGE_HOST is not supported; Bridge host is fixed to 127.0.0.1",
            code="HOST_OVERRIDE_FORBIDDEN",
        )
    if "PROTON_BRIDGE_PASSWORD" in os.environ or "PROTON_BRIDGE_PASS" in os.environ:
        raise ConfigurationError(
            "Bridge password environment variables are forbidden; store the credential in the OS "
            "keychain with `proton-safe-mcp setup`",
            code="ENV_SECRET_FORBIDDEN",
        )


def _read_only_from_env() -> bool:
    raw = os.environ.get("PROTON_MCP_READ_ONLY", "")
    if raw == "":
        return False
    normalized = raw.strip().lower()
    if normalized in {"1", "true", "yes"}:
        return True
    if normalized in {"0", "false", "no"}:
        return False
    raise ConfigurationError(
        "PROTON_MCP_READ_ONLY must be true, false, yes, no, 1, or 0",
        code="CONFIG_INVALID",
    )


def _positive_int(name: str, default: int, maximum: int) -> int:
    raw = os.environ.get(name, str(default))
    try:
        value = int(raw)
    except ValueError as exc:
        raise ConfigurationError(f"{name} must be an integer") from exc
    if not 1 <= value <= maximum:
        raise ConfigurationError(f"{name} must be between 1 and {maximum}")
    return value


def _sender_aliases(primary: str) -> tuple[str, ...]:
    """Return every configured From address this account may draft as, primary first."""
    raw = os.environ.get("PROTON_BRIDGE_ALIASES", "")
    if "\r" in raw or "\n" in raw:
        raise ConfigurationError("PROTON_BRIDGE_ALIASES must not contain a line break")
    senders = [primary]
    seen = {primary.casefold()}
    for item in raw.split(","):
        candidate = item.strip()
        if not candidate:
            continue
        address = validate_address(candidate, error=ConfigurationError)
        if address.casefold() in seen:
            continue
        seen.add(address.casefold())
        senders.append(address)
    if len(senders) > MAX_SENDER_ADDRESSES:
        raise ConfigurationError(
            f"PROTON_BRIDGE_ALIASES may list at most {MAX_SENDER_ADDRESSES - 1} addresses"
        )
    return tuple(senders)


def _default_state_dir() -> Path:
    """This account's state directory, as the platform resolves it."""
    return services().state_dir()


def _state_dir() -> Path:
    """The state directory, honouring an explicit absolute override."""
    return resolve_state_directory(os.environ.get("PROTON_MCP_STATE_DIR"), _default_state_dir())


def _quarantine_dir_from_env() -> Path | None:
    """Optional startup-only absolute quarantine directory override."""
    raw = os.environ.get("PROTON_MCP_QUARANTINE_DIR")
    if raw is None or raw == "":
        return None
    if not raw.strip():
        raise ConfigurationError(
            "PROTON_MCP_QUARANTINE_DIR must be an absolute path",
            code="CONFIG_INVALID",
        )
    candidate = Path(raw).expanduser()
    if not candidate.is_absolute():
        raise ConfigurationError(
            "PROTON_MCP_QUARANTINE_DIR must be an absolute path",
            code="CONFIG_INVALID",
        )
    if candidate.is_symlink():
        raise ConfigurationError(
            "PROTON_MCP_QUARANTINE_DIR must not be a symbolic link",
            code="CONFIG_INVALID",
        )
    resolved = candidate.resolve()
    if resolved == Path(resolved.anchor) or resolved == Path.home().resolve():
        raise ConfigurationError(
            "PROTON_MCP_QUARANTINE_DIR must be a dedicated subdirectory",
            code="CONFIG_INVALID",
        )
    return resolved


@dataclass(frozen=True, slots=True)
class Settings:
    bridge_user: str
    sender_addresses: tuple[str, ...]
    imap_port: int
    state_dir: Path
    max_attachment_bytes: int
    max_received_attachment_bytes: int
    max_chunk_bytes: int
    upload_ttl_seconds: int
    max_body_chars: int
    read_only: bool = False
    quarantine_override: Path | None = None
    config_source: ConfigSource = "environment"
    config_path: Path | None = None

    @property
    def bridge_host(self) -> str:
        """Loopback address where Proton Mail Bridge listens."""
        return BRIDGE_HOST

    @property
    def default_sender(self) -> str:
        """The From address used when a draft does not name one."""
        return self.sender_addresses[0]

    @property
    def uploads_dir(self) -> Path:
        return self.state_dir / "uploads"

    @property
    def quarantine_dir(self) -> Path:
        return (
            self.quarantine_override
            if self.quarantine_override is not None
            else (self.state_dir / "quarantine")
        )

    @property
    def pinned_cert_path(self) -> Path:
        return self.state_dir / "bridge_cert.pem"

    @property
    def audit_log_path(self) -> Path:
        return self.state_dir / "audit.jsonl"

    @property
    def bulk_undo_log_path(self) -> Path:
        return self.state_dir / "bulk_moves.jsonl"

    @property
    def allow_environment_secret(self) -> bool:
        """Environment secrets are forbidden across every configuration source."""
        return False

    @classmethod
    def from_env(cls, *, create_directories: bool = True) -> Settings:
        _reject_forbidden_environment()
        user = os.environ.get("PROTON_BRIDGE_USER", "").strip()
        if not user:
            raise ConfigurationError("PROTON_BRIDGE_USER is required")
        user = validate_address(user, error=ConfigurationError)

        settings = cls(
            bridge_user=user,
            # Allowlist fixed at startup: no MCP input can introduce a new From address.
            sender_addresses=_sender_aliases(user),
            imap_port=_positive_int("PROTON_IMAP_PORT", 1143, 65535),
            state_dir=_state_dir(),
            max_attachment_bytes=_positive_int(
                "PROTON_MCP_MAX_ATTACHMENT_BYTES", 20 * 1024 * 1024, 25 * 1024 * 1024
            ),
            max_received_attachment_bytes=_positive_int(
                "PROTON_MCP_MAX_RECEIVED_ATTACHMENT_BYTES",
                10 * 1024 * 1024,
                25 * 1024 * 1024,
            ),
            max_chunk_bytes=_positive_int("PROTON_MCP_MAX_CHUNK_BYTES", 384 * 1024, 1024 * 1024),
            upload_ttl_seconds=_positive_int("PROTON_MCP_UPLOAD_TTL_SECONDS", 1800, 86400),
            max_body_chars=_positive_int("PROTON_MCP_MAX_BODY_CHARS", 100_000, 500_000),
            read_only=_read_only_from_env(),
            quarantine_override=_quarantine_dir_from_env(),
        )
        if create_directories:
            settings.ensure_directories()
        return settings

    @classmethod
    def from_stored(
        cls,
        stored: StoredConfiguration,
        *,
        path: Path | None = None,
        create_directories: bool = True,
    ) -> Settings:
        """Build settings from a parsed managed configuration, while rejecting forbidden exports."""
        _reject_forbidden_environment()
        senders = (stored.bridge_user, *stored.aliases)
        if len(senders) > MAX_SENDER_ADDRESSES:
            raise ConfigurationError(
                f"A configuration may list at most {MAX_SENDER_ADDRESSES - 1} aliases",
                code="CONFIG_INVALID",
            )
        limits = {name: default for name, (default, _) in LIMIT_BOUNDS.items()}
        limits.update(stored.limits)
        quarantine_override: Path | None = None
        if stored.quarantine_dir is not None:
            if stored.quarantine_dir.is_symlink():
                raise ConfigurationError(
                    "[paths].quarantine_dir must not be a symbolic link",
                    code="CONFIG_INVALID",
                )
            quarantine_override = stored.quarantine_dir.resolve()
        settings = cls(
            bridge_user=stored.bridge_user,
            sender_addresses=senders,
            imap_port=stored.imap_port,
            state_dir=(stored.state_dir or _default_state_dir()).resolve(),
            max_attachment_bytes=limits["max_attachment_bytes"],
            max_received_attachment_bytes=limits["max_received_attachment_bytes"],
            max_chunk_bytes=limits["max_chunk_bytes"],
            upload_ttl_seconds=limits["upload_ttl_seconds"],
            max_body_chars=limits["max_body_chars"],
            read_only=stored.read_only,
            quarantine_override=quarantine_override,
            config_source="file",
            config_path=path,
        )
        if create_directories:
            settings.ensure_directories()
        return settings

    @classmethod
    def from_config_file(cls, path: Path, *, create_directories: bool = True) -> Settings:
        """Load the managed configuration, failing closed on forbidden environment variables."""
        _reject_forbidden_environment()
        resolved = Path(path)
        return cls.from_stored(
            configuration_store.read(resolved),
            path=resolved,
            create_directories=create_directories,
        )

    def ensure_directories(self) -> None:
        """Create the state directories, private to this account on either platform."""
        platform = services()
        for directory in (self.state_dir, self.uploads_dir, self.quarantine_dir):
            platform.ensure_private_directory(directory)


_startup_settings: Settings | None = None


def set_startup_settings(settings: Settings | None) -> None:
    """Pin the settings the tool surface must build itself against."""
    global _startup_settings
    _startup_settings = settings


def startup_settings() -> Settings:
    """Return the pinned settings, or resolve them from the environment."""
    if _startup_settings is not None:
        return _startup_settings
    return Settings.from_env()
