from __future__ import annotations

import pytest

from proton_safe_mcp.config import BRIDGE_HOST, Settings
from proton_safe_mcp.errors import ConfigurationError


def test_from_env_requires_user(monkeypatch, tmp_path):
    monkeypatch.delenv("PROTON_BRIDGE_USER", raising=False)
    monkeypatch.setenv("PROTON_MCP_STATE_DIR", str(tmp_path / "state"))
    with pytest.raises(ConfigurationError, match="PROTON_BRIDGE_USER"):
        Settings.from_env()


@pytest.mark.parametrize("user", ["user@example.com\r\nX: y", "user@example.com\nX"])
def test_from_env_rejects_header_injection_in_user(monkeypatch, tmp_path, user):
    monkeypatch.setenv("PROTON_BRIDGE_USER", user)
    monkeypatch.setenv("PROTON_MCP_STATE_DIR", str(tmp_path / "state"))
    with pytest.raises(ConfigurationError):
        Settings.from_env()


@pytest.mark.parametrize(
    "user",
    [
        "User <user@example.com>",
        "not-an-address",
        "user@exam..ple.com",
    ],
)
def test_from_env_rejects_a_non_bare_or_malformed_primary_sender(monkeypatch, tmp_path, user):
    monkeypatch.setenv("PROTON_BRIDGE_USER", user)
    monkeypatch.setenv("PROTON_MCP_STATE_DIR", str(tmp_path / "state"))

    with pytest.raises(ConfigurationError):
        Settings.from_env()


def test_bridge_host_is_immutable_loopback_and_cannot_be_passed(monkeypatch, tmp_path):
    assert BRIDGE_HOST == "127.0.0.1"
    monkeypatch.setenv("PROTON_BRIDGE_USER", "user@example.com")
    monkeypatch.setenv("PROTON_MCP_STATE_DIR", str(tmp_path / "state"))
    settings = Settings.from_env()
    assert settings.bridge_host == "127.0.0.1"
    assert settings.pinned_cert_path == settings.state_dir / "bridge_cert.pem"
    assert settings.audit_log_path == settings.state_dir / "audit.jsonl"

    with pytest.raises(TypeError):
        Settings(  # type: ignore[call-arg]
            bridge_user="user@example.com",
            sender_addresses=("user@example.com",),
            bridge_host="10.0.0.1",
            imap_port=1143,
            state_dir=tmp_path / "state",
            max_attachment_bytes=1024,
            max_received_attachment_bytes=1024,
            max_chunk_bytes=1024,
            upload_ttl_seconds=60,
            max_body_chars=1000,
        )


@pytest.mark.parametrize("host_value", ["evil.example.com", "127.0.0.1", ""])
def test_proton_bridge_host_env_is_rejected_in_every_mode(
    monkeypatch, tmp_path, host_value, write_managed_config, managed_config_path
):
    monkeypatch.setenv("PROTON_BRIDGE_USER", "user@example.com")
    monkeypatch.setenv("PROTON_MCP_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("PROTON_BRIDGE_HOST", host_value)
    write_managed_config(managed_config_path)

    with pytest.raises(ConfigurationError) as env_exc:
        Settings.from_env()
    assert env_exc.value.code == "HOST_OVERRIDE_FORBIDDEN"

    with pytest.raises(ConfigurationError) as file_exc:
        Settings.from_config_file(managed_config_path)
    assert file_exc.value.code == "HOST_OVERRIDE_FORBIDDEN"


@pytest.mark.parametrize("secret_var", ["PROTON_BRIDGE_PASSWORD", "PROTON_BRIDGE_PASS"])
@pytest.mark.parametrize("secret_val", ["super-secret-value", ""])
def test_password_env_vars_are_rejected_without_echoing(
    monkeypatch, tmp_path, secret_var, secret_val, write_managed_config, managed_config_path
):
    monkeypatch.setenv("PROTON_BRIDGE_USER", "user@example.com")
    monkeypatch.setenv("PROTON_MCP_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv(secret_var, secret_val)
    write_managed_config(managed_config_path)

    with pytest.raises(ConfigurationError) as env_exc:
        Settings.from_env()
    assert env_exc.value.code == "ENV_SECRET_FORBIDDEN"
    if secret_val:
        assert secret_val not in str(env_exc.value)

    with pytest.raises(ConfigurationError) as file_exc:
        Settings.from_config_file(managed_config_path)
    assert file_exc.value.code == "ENV_SECRET_FORBIDDEN"
    if secret_val:
        assert secret_val not in str(file_exc.value)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("", False),
        ("0", False),
        ("false", False),
        ("FALSE", False),
        ("no", False),
        ("NO", False),
        ("1", True),
        ("true", True),
        ("TRUE", True),
        ("yes", True),
        ("YES", True),
    ],
)
def test_read_only_env_flag_parsing(monkeypatch, tmp_path, raw, expected):
    monkeypatch.setenv("PROTON_BRIDGE_USER", "user@example.com")
    monkeypatch.setenv("PROTON_MCP_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("PROTON_MCP_READ_ONLY", raw)

    settings = Settings.from_env(create_directories=False)
    assert settings.read_only is expected


@pytest.mark.parametrize("raw", ["2", "maybe", "enabled", "   "])
def test_read_only_env_rejects_invalid_values(monkeypatch, tmp_path, raw):
    monkeypatch.setenv("PROTON_BRIDGE_USER", "user@example.com")
    monkeypatch.setenv("PROTON_MCP_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("PROTON_MCP_READ_ONLY", raw)

    with pytest.raises(ConfigurationError):
        Settings.from_env(create_directories=False)


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("PROTON_IMAP_PORT", "not-a-number"),
        ("PROTON_IMAP_PORT", "0"),
        ("PROTON_IMAP_PORT", "70000"),
        ("PROTON_MCP_MAX_ATTACHMENT_BYTES", str(100 * 1024 * 1024)),
        ("PROTON_MCP_MAX_RECEIVED_ATTACHMENT_BYTES", str(100 * 1024 * 1024)),
    ],
)
def test_from_env_rejects_out_of_range_values(monkeypatch, tmp_path, name, value):
    monkeypatch.setenv("PROTON_BRIDGE_USER", "user@example.com")
    monkeypatch.setenv("PROTON_MCP_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv(name, value)
    with pytest.raises(ConfigurationError, match=name):
        Settings.from_env()


def test_received_attachment_extraction_limit_is_configurable(monkeypatch, tmp_path):
    monkeypatch.setenv("PROTON_BRIDGE_USER", "user@example.com")
    monkeypatch.setenv("PROTON_MCP_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("PROTON_MCP_MAX_RECEIVED_ATTACHMENT_BYTES", "123456")

    settings = Settings.from_env()

    assert settings.max_received_attachment_bytes == 123456


@pytest.mark.posix_only
def test_state_directories_are_private(monkeypatch, tmp_path):
    monkeypatch.setenv("PROTON_BRIDGE_USER", "user@example.com")
    monkeypatch.setenv("PROTON_MCP_STATE_DIR", str(tmp_path / "state"))
    settings = Settings.from_env()
    for directory in (settings.state_dir, settings.uploads_dir):
        assert directory.is_dir()
        assert directory.stat().st_mode & 0o777 == 0o700


def test_sender_aliases_are_allowlisted_primary_first(monkeypatch, tmp_path):
    monkeypatch.setenv("PROTON_BRIDGE_USER", "user@example.com")
    monkeypatch.setenv("PROTON_MCP_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv(
        "PROTON_BRIDGE_ALIASES",
        " billing@example.com , USER@example.com ,, legal@example.com ",
    )

    settings = Settings.from_env()

    # The primary address stays first and is never duplicated by a differently cased alias.
    assert settings.sender_addresses == (
        "user@example.com",
        "billing@example.com",
        "legal@example.com",
    )
    assert settings.default_sender == "user@example.com"


def test_sender_addresses_default_to_the_primary_address_alone(monkeypatch, tmp_path):
    monkeypatch.setenv("PROTON_BRIDGE_USER", "user@example.com")
    monkeypatch.setenv("PROTON_MCP_STATE_DIR", str(tmp_path / "state"))

    assert Settings.from_env().sender_addresses == ("user@example.com",)


@pytest.mark.parametrize(
    "aliases",
    [
        "Billing <billing@example.com>",
        "billing@example.com\r\nBcc: attacker@example.com",
        "not-an-address",
        "billing@example.com, attacker@exam..ple.com",
        ",".join(f"alias{index}@example.com" for index in range(25)),
    ],
)
def test_malformed_sender_aliases_stop_the_server(monkeypatch, tmp_path, aliases):
    monkeypatch.setenv("PROTON_BRIDGE_USER", "user@example.com")
    monkeypatch.setenv("PROTON_MCP_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("PROTON_BRIDGE_ALIASES", aliases)

    with pytest.raises(ConfigurationError):
        Settings.from_env()


@pytest.mark.posix_only
@pytest.mark.parametrize("xdg_state_home", ["", "relative/state"])
def test_empty_or_relative_xdg_state_home_is_ignored(monkeypatch, tmp_path, xdg_state_home):
    """A relative XDG_STATE_HOME must never stage attachments in the working directory."""
    monkeypatch.setenv("PROTON_BRIDGE_USER", "user@example.com")
    monkeypatch.delenv("PROTON_MCP_STATE_DIR", raising=False)
    monkeypatch.setenv("XDG_STATE_HOME", xdg_state_home)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path / "..")

    settings = Settings.from_env(create_directories=False)

    assert settings.state_dir == tmp_path / ".local" / "state" / "proton-safe-mcp"


@pytest.mark.posix_only
def test_absolute_xdg_state_home_is_honoured(monkeypatch, tmp_path):
    monkeypatch.setenv("PROTON_BRIDGE_USER", "user@example.com")
    monkeypatch.delenv("PROTON_MCP_STATE_DIR", raising=False)
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))

    settings = Settings.from_env(create_directories=False)

    assert settings.state_dir == tmp_path / "xdg" / "proton-safe-mcp"
