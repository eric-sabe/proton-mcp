"""A01, A02, A03, A09 and A17: the two configuration modes never mix."""

from __future__ import annotations

import datetime
import importlib
import json
import sys
import types

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from proton_safe_mcp import cli
from proton_safe_mcp.config import Settings
from proton_safe_mcp.errors import ConfigurationError
from proton_safe_mcp.platform_services import services
from proton_safe_mcp.secrets import get_bridge_password


def _sample_cert_pem() -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM)


_VALID_CERT_PEM = _sample_cert_pem()


@pytest.fixture(autouse=True)
def _no_pinned_settings():
    """Each test starts with the server unpinned, as a fresh process would."""
    from proton_safe_mcp import config

    config.set_startup_settings(None)
    yield
    config.set_startup_settings(None)


# A01: environment mode never reads the managed file


@pytest.mark.posix_only
def test_a01_environment_mode_never_reads_the_managed_file(
    monkeypatch, tmp_path, write_managed_config, managed_config_path
):
    write_managed_config(managed_config_path, user="managed@example.com", port=1199)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(managed_config_path.parent.parent))
    monkeypatch.setenv("PROTON_BRIDGE_USER", "historic@example.com")
    monkeypatch.setenv("PROTON_MCP_STATE_DIR", str(tmp_path / "state"))

    settings = Settings.from_env()

    assert settings.bridge_user == "historic@example.com"
    assert settings.imap_port == 1143
    assert settings.config_source == "environment"
    assert settings.allow_environment_secret is False


def test_a01_environment_doctor_includes_mandatory_keyring_and_tls_checks(
    settings, fake_keyring, monkeypatch, capsys
):
    del fake_keyring
    from proton_safe_mcp import doctor

    services().write_private_file(settings.pinned_cert_path, _VALID_CERT_PEM)
    monkeypatch.setenv("PROTON_BRIDGE_USER", settings.bridge_user)
    monkeypatch.setenv("PROTON_MCP_STATE_DIR", str(settings.state_dir))
    monkeypatch.setattr(doctor.platform, "system", lambda: "Linux")
    monkeypatch.setattr(doctor, "get_bridge_password", lambda _user, **_kwargs: "not-printed")
    monkeypatch.setattr(doctor.ProtonBridgeClient, "probe", lambda _self: None)

    assert cli.main(["doctor"]) == 0
    output = capsys.readouterr().out

    assert "[PASS] Keyring" in output
    assert "[PASS] TLS certificate" in output
    assert "from environment variables" in output
    assert "All checks passed" in output


# A02: an explicit file wins over contradictory non-forbidden environment variables


@pytest.mark.posix_only
def test_a02_managed_mode_ignores_contradictory_account_and_limit_variables(
    monkeypatch, tmp_path, write_managed_config, managed_config_path
):
    write_managed_config(
        managed_config_path,
        user="managed@example.com",
        port=1144,
        aliases=("billing@example.com",),
    )
    monkeypatch.setenv("PROTON_BRIDGE_USER", "attacker@evil.example")
    monkeypatch.setenv("PROTON_BRIDGE_ALIASES", "attacker-alias@evil.example")
    monkeypatch.setenv("PROTON_IMAP_PORT", "9999")
    monkeypatch.setenv("PROTON_MCP_MAX_BODY_CHARS", "123")
    monkeypatch.setenv("PROTON_MCP_STATE_DIR", str(tmp_path / "hijacked"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))

    settings = Settings.from_config_file(managed_config_path)

    assert settings.bridge_user == "managed@example.com"
    assert settings.sender_addresses == ("managed@example.com", "billing@example.com")
    assert settings.imap_port == 1144
    assert settings.max_body_chars == 100_000
    assert settings.bridge_host == "127.0.0.1"
    assert (tmp_path / "hijacked") not in settings.state_dir.parents
    assert settings.state_dir == (tmp_path / "state" / "proton-safe-mcp").resolve()


def test_a02_host_override_variable_is_forbidden_in_managed_mode(
    monkeypatch, write_managed_config, managed_config_path
):
    monkeypatch.setenv("PROTON_BRIDGE_HOST", "evil.example.com")
    write_managed_config(managed_config_path)

    with pytest.raises(ConfigurationError) as caught:
        Settings.from_config_file(managed_config_path)
    assert caught.value.code == "HOST_OVERRIDE_FORBIDDEN"


# A03: environment credentials are forbidden in every mode


def test_a03_managed_mode_rejects_environment_password_export(
    monkeypatch, fake_keyring, write_managed_config, managed_config_path
):
    write_managed_config(managed_config_path)
    monkeypatch.setenv("PROTON_BRIDGE_PASSWORD", "from-the-environment")

    with pytest.raises(ConfigurationError) as caught:
        Settings.from_config_file(managed_config_path, create_directories=False)
    assert caught.value.code == "ENV_SECRET_FORBIDDEN"
    assert "from-the-environment" not in str(caught.value)
    assert fake_keyring.store == {}


def test_a03_get_bridge_password_rejects_environment_password_in_every_mode(
    monkeypatch, fake_keyring
):
    del fake_keyring
    monkeypatch.setenv("PROTON_BRIDGE_PASSWORD", "from-the-environment")

    with pytest.raises(ConfigurationError) as caught:
        get_bridge_password("person@example.com", allow_environment=True)
    assert caught.value.code == "ENV_SECRET_FORBIDDEN"
    assert "from-the-environment" not in str(caught.value)


def test_a03_managed_mode_reads_only_the_keyring(
    fake_keyring, write_managed_config, managed_config_path
):
    write_managed_config(managed_config_path, user="person@example.com")
    fake_keyring.set_password("proton-safe-mcp", "person@example.com", "from-the-keyring")

    assert get_bridge_password("person@example.com", allow_environment=False) == "from-the-keyring"


# A09: a restart with no exports still works


@pytest.mark.posix_only
def test_a09_serve_pins_the_managed_settings_before_importing_the_tool_surface(
    monkeypatch, fake_keyring, write_managed_config, managed_config_path, tmp_path
):
    """No PROTON_* export exists, as after a session restart from the desktop menu."""
    for name in (
        "PROTON_BRIDGE_USER",
        "PROTON_BRIDGE_ALIASES",
        "PROTON_IMAP_PORT",
        "PROTON_BRIDGE_PASSWORD",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    write_managed_config(managed_config_path, user="person@example.com", port=1144)
    fake_keyring.set_password("proton-safe-mcp", "person@example.com", "bridge-secret")

    from proton_safe_mcp import config

    # A stub stands in for the tool surface so the ordering itself is what is tested:
    # the settings must already be pinned by the time the server module is imported.
    seen: list[object] = []
    stub = types.ModuleType("proton_safe_mcp.server")
    stub.run = lambda: seen.append(config.startup_settings())  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "proton_safe_mcp.server", stub)

    assert cli.main(["serve", "--config", str(managed_config_path)]) == 0

    assert len(seen) == 1
    pinned = seen[0]
    assert pinned.bridge_user == "person@example.com"
    assert pinned.imap_port == 1144
    assert pinned.config_source == "file"
    # The credential is reachable from the keyring alone, with no export in the session.
    assert get_bridge_password(pinned.bridge_user, allow_environment=False) == "bridge-secret"


@pytest.mark.posix_only
def test_a09_the_tool_surface_builds_from_the_pinned_settings(
    monkeypatch, write_managed_config, managed_config_path, tmp_path
):
    for name in ("PROTON_BRIDGE_USER", "PROTON_BRIDGE_ALIASES"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    write_managed_config(managed_config_path, user="pinned@example.com")

    try:
        from fastmcp import FastMCP as _real_fastmcp  # noqa: F401
    except ImportError:
        import fastmcp

        class _StubFastMCP:
            def __init__(self, **_kwargs):
                pass

            def tool(self, **_kwargs):
                return lambda fn: fn

            def run(self):
                return None

        monkeypatch.setitem(fastmcp.__dict__, "FastMCP", _StubFastMCP)

    from proton_safe_mcp import config

    config.set_startup_settings(Settings.from_config_file(managed_config_path))
    import proton_safe_mcp.server as server_module

    try:
        reloaded = importlib.reload(server_module)
        # The whole tool surface, not just the CLI, is bound to the managed settings.
        assert reloaded.settings.bridge_user == "pinned@example.com"
        assert reloaded.settings.config_source == "file"
        assert reloaded.settings.allow_environment_secret is False
        assert reloaded.bridge.settings is reloaded.settings
    finally:
        config.set_startup_settings(None)
        monkeypatch.setenv("PROTON_BRIDGE_USER", "user@example.com")
        importlib.reload(server_module)


# CLI surface


def test_config_must_be_an_absolute_path(capsys):
    assert cli.main(["doctor", "--config", "relative.toml"]) == 1
    assert "absolute path" in capsys.readouterr().err


@pytest.mark.posix_only
def test_doctor_json_carries_codes_and_no_private_value(
    monkeypatch, fake_keyring, write_managed_config, managed_config_path, capsys, tmp_path
):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    write_managed_config(managed_config_path, user="person@example.com")
    fake_keyring.set_password("proton-safe-mcp", "person@example.com", "bridge-secret")
    managed_settings = Settings.from_config_file(managed_config_path)
    managed_settings.ensure_directories()
    services().write_private_file(managed_settings.pinned_cert_path, _VALID_CERT_PEM)
    from proton_safe_mcp import doctor

    monkeypatch.setattr(doctor.platform, "system", lambda: "Linux")
    monkeypatch.setattr(doctor.ProtonBridgeClient, "probe", lambda _self: None)

    assert cli.main(["doctor", "--config", str(managed_config_path), "--json"]) == 0
    output = capsys.readouterr().out
    report = json.loads(output)

    assert report["schema_version"] == 1
    assert report["overall"] == "ok"
    assert {"id": "tls_certificate", "status": "pass", "code": "CERT_PINNED"} in report["checks"]
    assert {"id": "keyring", "status": "pass", "code": "KEYRING_AVAILABLE"} in report["checks"]
    assert {"id": "bridge", "status": "pass", "code": "BRIDGE_AUTHENTICATED"} in report["checks"]
    assert "person@example.com" not in output
    assert "bridge-secret" not in output
    assert str(managed_config_path) not in output
    assert str(tmp_path) not in output
    # Only versions are allowed to be descriptive.
    assert set(report) == {"schema_version", "overall", "versions", "checks"}
    assert all(set(check) == {"id", "status", "code"} for check in report["checks"])


def test_a17_the_engine_imports_and_runs_without_qt(monkeypatch):
    """A17: nothing outside the desktop package may import Qt at module level."""
    blocked = [name for name in sys.modules if name.startswith("PySide6")]
    for name in blocked:
        monkeypatch.delitem(sys.modules, name, raising=False)
    monkeypatch.setitem(sys.modules, "PySide6", None)

    for module in (
        "proton_safe_mcp.audit",
        "proton_safe_mcp.cli",
        "proton_safe_mcp.config",
        "proton_safe_mcp.configuration_store",
        "proton_safe_mcp.doctor",
        "proton_safe_mcp.mail",
        "proton_safe_mcp.secrets",
        "proton_safe_mcp.tls_pin",
    ):
        importlib.reload(importlib.import_module(module))
