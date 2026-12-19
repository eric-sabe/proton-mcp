from __future__ import annotations

import sys
import types

import pytest

from proton_safe_mcp import cli, config
from proton_safe_mcp.tls_pin import PinnedCertificate

_SAMPLE_CERT = PinnedCertificate(
    pem_text="-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n",
    der_bytes=b"\x00",
    sha256_hex="00" * 32,
    fingerprint=":".join(["AA"] * 32),
)


@pytest.fixture(autouse=True)
def _isolated_cli_state(fake_keyring):
    """Never touch the real OS keychain, and unpin startup settings around each test."""
    del fake_keyring
    config.set_startup_settings(None)
    yield
    config.set_startup_settings(None)


@pytest.fixture
def env(monkeypatch, settings):
    monkeypatch.setenv("PROTON_BRIDGE_USER", settings.bridge_user)
    monkeypatch.setenv("PROTON_MCP_STATE_DIR", str(settings.state_dir))
    return settings


@pytest.mark.parametrize("command", ["approve", "reject", "show"])
def test_draft_approval_commands_are_gone(command, capsys):
    """No draft approval state machine exists, so the CLI must not offer one."""
    with pytest.raises(SystemExit) as excinfo:
        cli.main([command, "0" * 32])
    assert excinfo.value.code == 2
    assert "invalid choice" in capsys.readouterr().err


def test_a_command_is_required():
    with pytest.raises(SystemExit) as excinfo:
        cli.main([])
    assert excinfo.value.code == 2


def test_configuration_error_is_reported_without_a_traceback(monkeypatch, capsys):
    monkeypatch.delenv("PROTON_BRIDGE_USER", raising=False)
    assert cli.main(["setup"]) == 1
    assert "PROTON_BRIDGE_USER is required" in capsys.readouterr().err


def _answer_prompts(monkeypatch, *answers):
    remaining = list(answers)
    monkeypatch.setattr(cli.getpass, "getpass", lambda _prompt: remaining.pop(0))


def test_setup_pins_cert_and_stores_bridge_password_in_the_keyring(env, monkeypatch, capsys):
    learned: list[tuple[int, object, bool]] = []
    stored: dict[str, str] = {}
    _answer_prompts(monkeypatch, "bridge-password", "bridge-password")
    monkeypatch.setattr(
        cli,
        "learn_bridge_certificate",
        lambda port, path, *, overwrite=False: (
            learned.append((port, path, overwrite)) or _SAMPLE_CERT
        ),
    )
    monkeypatch.setattr(
        cli,
        "store_bridge_password",
        lambda user, password: stored.update(user=user, secret=password),
    )

    assert cli.main(["setup"]) == 0
    out = capsys.readouterr().out
    assert learned == [(env.imap_port, env.pinned_cert_path, False)]
    assert _SAMPLE_CERT.fingerprint in out
    assert stored == {"user": env.bridge_user, "secret": "bridge-password"}
    assert "stored in the OS keyring" in out


def test_setup_loads_existing_cert_when_present_without_rotate_flag(env, monkeypatch, capsys):
    env.pinned_cert_path.write_text(_SAMPLE_CERT.pem_text, encoding="ascii")
    env.pinned_cert_path.chmod(0o600)
    _answer_prompts(monkeypatch, "bridge-password", "bridge-password")
    monkeypatch.setattr(
        cli,
        "learn_bridge_certificate",
        lambda *_a, **_kw: pytest.fail(
            "existing cert must not be re-learned without --rotate-cert"
        ),
    )
    monkeypatch.setattr(cli, "load_pinned_certificate", lambda _path: _SAMPLE_CERT)

    assert cli.main(["setup"]) == 0
    out = capsys.readouterr().out
    assert _SAMPLE_CERT.fingerprint in out
    assert "stored in the OS keyring" in out


def test_setup_cert_only_and_rotate_cert_skip_password_prompt(env, monkeypatch, capsys):
    calls: list[bool] = []
    monkeypatch.setattr(
        cli,
        "learn_bridge_certificate",
        lambda _port, _path, *, overwrite=False: calls.append(overwrite) or _SAMPLE_CERT,
    )
    monkeypatch.setattr(
        cli.getpass,
        "getpass",
        lambda _prompt: pytest.fail("--cert-only must not prompt for a password"),
    )

    assert cli.main(["setup", "--rotate-cert", "--cert-only"]) == 0
    assert calls == [True]
    assert _SAMPLE_CERT.fingerprint in capsys.readouterr().out


def test_setup_password_only_skips_certificate_learning(env, monkeypatch, capsys):
    stored: dict[str, str] = {}
    _answer_prompts(monkeypatch, "rotated-password", "rotated-password")
    monkeypatch.setattr(
        cli,
        "learn_bridge_certificate",
        lambda *_a, **_kw: pytest.fail("--password-only must not touch the pinned certificate"),
    )
    monkeypatch.setattr(
        cli,
        "load_pinned_certificate",
        lambda *_a, **_kw: pytest.fail("--password-only must not load the pinned certificate"),
    )
    monkeypatch.setattr(
        cli,
        "store_bridge_password",
        lambda user, password: stored.update(user=user, secret=password),
    )

    assert cli.main(["setup", "--password-only"]) == 0
    assert stored == {"user": env.bridge_user, "secret": "rotated-password"}
    assert "stored in the OS keyring" in capsys.readouterr().out


def test_setup_rejects_incompatible_flags(env, capsys):
    del env
    assert cli.main(["setup", "--rotate-cert", "--password-only"]) == 1
    assert "--rotate-cert cannot be combined with --password-only" in capsys.readouterr().err

    with pytest.raises(SystemExit) as excinfo:
        cli.main(["setup", "--cert-only", "--password-only"])
    assert excinfo.value.code == 2


def test_setup_rejects_mismatched_passwords(env, monkeypatch, capsys):
    _answer_prompts(monkeypatch, "one", "two")
    monkeypatch.setattr(cli, "learn_bridge_certificate", lambda *_a, **_kw: _SAMPLE_CERT)
    monkeypatch.setattr(
        cli, "store_bridge_password", lambda *_args: pytest.fail("must not store a credential")
    )

    assert cli.main(["setup"]) == 1
    assert "Passwords do not match" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("extra_args", "expected_read_only"), [([], False), (["--read-only"], True)]
)
def test_serve_pins_startup_settings_and_applies_read_only_flag(
    env, monkeypatch, extra_args, expected_read_only
):
    del env
    seen: list[config.Settings] = []
    stub = types.ModuleType("proton_safe_mcp.server")
    stub.run = lambda: seen.append(config.startup_settings())  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "proton_safe_mcp.server", stub)

    assert cli.main(["serve", *extra_args]) == 0
    assert len(seen) == 1
    assert seen[0].read_only is expected_read_only
