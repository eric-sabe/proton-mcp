from __future__ import annotations

import datetime
import json
from pathlib import Path

import keyring.errors
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from proton_safe_mcp import cli, doctor
from proton_safe_mcp.errors import BridgeError, ConfigurationError
from proton_safe_mcp.platform_services import services


@pytest.fixture(autouse=True)
def _isolated_keyring(fake_keyring):
    """Ensure doctor tests never touch the host OS keychain."""
    return fake_keyring


def _sample_pem() -> bytes:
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


_VALID_CERT_PEM = _sample_pem()


def _write_pinned_cert(cert_path: Path) -> None:
    services().write_private_file(cert_path, _VALID_CERT_PEM)


def _configure(settings, monkeypatch, *, with_cert: bool = True):
    monkeypatch.setenv("PROTON_BRIDGE_USER", settings.bridge_user)
    monkeypatch.setenv("PROTON_MCP_STATE_DIR", str(settings.state_dir))
    if with_cert:
        _write_pinned_cert(settings.pinned_cert_path)


@pytest.mark.parametrize(
    ("os_name", "expected_store"),
    [
        ("Darwin", "macOS Keychain"),
        ("Linux", "Secret Service"),
    ],
)
def test_doctor_reports_a_privacy_safe_success_on_macos_and_linux(
    settings, monkeypatch, capsys, os_name, expected_store
):
    _configure(settings, monkeypatch)
    monkeypatch.setattr(doctor.platform, "system", lambda: os_name)
    monkeypatch.setattr(doctor, "get_bridge_password", lambda _user, **_kwargs: "not-printed")
    monkeypatch.setattr(
        doctor.ProtonBridgeClient,
        "probe",
        lambda _self: None,
    )

    assert cli.main(["doctor"]) == 0
    output = capsys.readouterr().out
    assert f"[PASS] Platform: {os_name} (supported)" in output
    assert f"[PASS] Keyring: {expected_store} is available for this session" in output
    assert "[PASS] TLS certificate: pinned SHA-256 " in output
    assert "All checks passed" in output
    assert "authenticated IMAP connection succeeded" in output
    assert settings.bridge_user not in output
    assert str(settings.pinned_cert_path) not in output
    assert "not-printed" not in output


def test_doctor_reports_windows_credential_manager_on_windows(as_windows, monkeypatch):
    del as_windows
    monkeypatch.setattr(doctor.platform, "system", lambda: "Windows")
    assert doctor._platform_check().status == "PASS"
    assert "Credential Manager" in doctor._keyring_detail("available")


def test_doctor_reports_missing_configuration_without_crashing(monkeypatch, capsys):
    monkeypatch.delenv("PROTON_BRIDGE_USER", raising=False)
    monkeypatch.setattr(doctor.platform, "system", lambda: "Linux")

    assert cli.main(["doctor"]) == 1
    output = capsys.readouterr().out
    assert "[FAIL] Configuration: PROTON_BRIDGE_USER is required" in output
    assert "[SKIP] TLS certificate" in output
    assert "[PASS] Keyring" in output
    assert "[SKIP] Credential" in output
    assert "[SKIP] Bridge" in output


def test_doctor_redacts_configuration_os_errors(monkeypatch, capsys):
    monkeypatch.setattr(doctor.platform, "system", lambda: "Linux")

    def fail_configuration(_cls, **_kwargs):
        raise OSError(5, "private path not printed")

    monkeypatch.setattr(doctor.Settings, "from_env", classmethod(fail_configuration))

    assert cli.main(["doctor"]) == 1
    output = capsys.readouterr().out
    assert "[FAIL] Configuration: could not read local configuration (OSError)" in output
    assert "private path not printed" not in output


def test_doctor_fails_when_environment_password_is_exported(settings, monkeypatch, capsys):
    _configure(settings, monkeypatch)
    monkeypatch.setattr(doctor.platform, "system", lambda: "Darwin")
    monkeypatch.setenv("PROTON_BRIDGE_PASSWORD", "not-printed")
    monkeypatch.setattr(doctor.ProtonBridgeClient, "probe", _refuse_bridge)

    assert cli.main(["doctor"]) == 1
    output = capsys.readouterr().out
    assert "[FAIL] Configuration" in output
    assert "forbidden" in output
    assert "not-printed" not in output


def test_doctor_reports_bridge_failure(settings, monkeypatch, capsys):
    _configure(settings, monkeypatch)
    monkeypatch.setattr(doctor.platform, "system", lambda: "Linux")
    monkeypatch.setattr(doctor, "get_bridge_password", lambda _user, **_kwargs: "not-printed")

    def fail(_self):
        raise BridgeError("Proton Bridge IMAP error: connection refused")

    monkeypatch.setattr(doctor.ProtonBridgeClient, "probe", fail)

    assert cli.main(["doctor"]) == 1
    output = capsys.readouterr().out
    assert "[FAIL] Bridge" in output
    assert "connection refused" in output
    assert "not-printed" not in output


def test_doctor_rejects_unsupported_platform(settings, monkeypatch, capsys):
    _configure(settings, monkeypatch)
    monkeypatch.setattr(doctor.platform, "system", lambda: "FreeBSD")

    def unexpected_call(*_args, **_kwargs):
        raise AssertionError("unsupported platforms must not access credentials or Bridge")

    monkeypatch.setattr(doctor, "get_bridge_password", unexpected_call)
    monkeypatch.setattr(doctor.ProtonBridgeClient, "probe", unexpected_call)

    assert cli.main(["doctor"]) == 1
    assert "[FAIL] Platform: FreeBSD (macOS, Linux, or Windows required)" in capsys.readouterr().out


def test_doctor_does_not_create_the_state_directory(tmp_path, monkeypatch, capsys):
    state_dir = tmp_path / "missing" / "state"
    monkeypatch.setenv("PROTON_BRIDGE_USER", "bridge-user@example.com")
    monkeypatch.setenv("PROTON_MCP_STATE_DIR", str(state_dir))
    monkeypatch.setattr(doctor.platform, "system", lambda: "Linux")
    monkeypatch.setattr(doctor, "get_bridge_password", lambda _user, **_kwargs: "not-printed")
    monkeypatch.setattr(doctor.ProtonBridgeClient, "probe", _refuse_bridge)

    assert cli.main(["doctor"]) == 1
    output = capsys.readouterr().out
    assert "[WARN] State directory: not created yet" in output
    assert "[FAIL] TLS certificate: No pinned Bridge TLS certificate found" in output
    assert not state_dir.exists()


def test_doctor_reports_tls_certificate_failures_without_leaking_paths(
    settings, monkeypatch, capsys
):
    _configure(settings, monkeypatch, with_cert=False)
    monkeypatch.setattr(doctor.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(doctor, "get_bridge_password", lambda _user, **_kwargs: "not-printed")
    monkeypatch.setattr(doctor.ProtonBridgeClient, "probe", _refuse_bridge)

    assert cli.main(["doctor", "--json"]) == 1
    missing_raw = capsys.readouterr().out
    missing_report = json.loads(missing_raw)
    assert {"id": "tls_certificate", "status": "fail", "code": "CERT_MISSING"} in missing_report[
        "checks"
    ]
    assert str(settings.state_dir) not in missing_raw

    services().write_private_file(settings.pinned_cert_path, b"not-valid-pem")
    assert cli.main(["doctor", "--json"]) == 1
    invalid_raw = capsys.readouterr().out
    invalid_report = json.loads(invalid_raw)
    assert {"id": "tls_certificate", "status": "fail", "code": "CERT_INVALID"} in invalid_report[
        "checks"
    ]
    assert str(settings.state_dir) not in invalid_raw

    if services().name == "posix":
        _write_pinned_cert(settings.pinned_cert_path)
        settings.pinned_cert_path.chmod(0o644)
        assert cli.main(["doctor", "--json"]) == 1
        perm_raw = capsys.readouterr().out
        perm_report = json.loads(perm_raw)
        assert {
            "id": "tls_certificate",
            "status": "fail",
            "code": "CERT_PERMISSIONS",
        } in perm_report["checks"]
        assert str(settings.state_dir) not in perm_raw


def test_doctor_reports_state_directory_inspection_failure(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(doctor.platform, "system", lambda: "Linux")

    class UnreadableStateDirectory:
        def exists(self):
            raise PermissionError("private path not printed")

        def stat(self):
            raise PermissionError("private path not printed")

    class DiagnosticSettings:
        bridge_user = "bridge-user"
        sender_addresses = ("bridge-user",)
        state_dir = UnreadableStateDirectory()
        pinned_cert_path = tmp_path / "missing_cert.pem"
        config_source = "environment"

    monkeypatch.setattr(
        doctor.Settings,
        "from_env",
        classmethod(lambda _cls, **_kwargs: DiagnosticSettings()),
    )
    monkeypatch.setattr(doctor, "get_bridge_password", lambda _user, **_kwargs: "not-printed")
    monkeypatch.setattr(doctor.ProtonBridgeClient, "probe", _refuse_bridge)

    assert cli.main(["doctor"]) == 1
    output = capsys.readouterr().out
    assert "[FAIL] State directory: could not inspect permissions" in output
    assert "private path not printed" not in output


@pytest.mark.posix_only
def test_doctor_rejects_private_but_unusable_state_directory(settings, monkeypatch, capsys):
    _configure(settings, monkeypatch)
    monkeypatch.setattr(doctor.platform, "system", lambda: "Linux")
    monkeypatch.setattr(doctor, "get_bridge_password", lambda _user, **_kwargs: "not-printed")
    monkeypatch.setattr(doctor.ProtonBridgeClient, "probe", _refuse_bridge)
    settings.state_dir.chmod(0o000)

    try:
        assert cli.main(["doctor"]) == 1
        output = capsys.readouterr().out
        assert "[FAIL] State directory" in output
        assert "must grant rwx to the owner" in output
    finally:
        settings.state_dir.chmod(0o700)


def _refuse_bridge(_self):
    raise AssertionError("Bridge must not be probed when prerequisites fail")


def test_doctor_hides_keyring_failure_details_and_skips_the_bridge(settings, monkeypatch, capsys):
    _configure(settings, monkeypatch)
    monkeypatch.setattr(doctor.platform, "system", lambda: "Linux")

    def fail(_user, **_kwargs):
        raise keyring.errors.KeyringError("private path not printed")

    monkeypatch.setattr(doctor, "get_bridge_password", fail)
    monkeypatch.setattr(doctor.ProtonBridgeClient, "probe", _refuse_bridge)

    assert cli.main(["doctor"]) == 1
    output = capsys.readouterr().out
    assert "[FAIL] Credential: OS keyring lookup failed (KeyringError)" in output
    assert "private path not printed" not in output
    assert "[SKIP] Bridge: configuration, TLS certificate, and credential must pass first" in output


def test_doctor_reports_a_credential_that_was_never_stored(settings, monkeypatch, capsys):
    _configure(settings, monkeypatch)
    monkeypatch.setattr(doctor.platform, "system", lambda: "Linux")

    def fail(_user, **_kwargs):
        raise ConfigurationError("No Proton Bridge password found. Run setup first.")

    monkeypatch.setattr(doctor, "get_bridge_password", fail)
    monkeypatch.setattr(doctor.ProtonBridgeClient, "probe", _refuse_bridge)

    assert cli.main(["doctor"]) == 1
    output = capsys.readouterr().out
    assert "[FAIL] Credential: No Proton Bridge password found" in output
    assert "[SKIP] Bridge" in output
