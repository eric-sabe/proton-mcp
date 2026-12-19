"""Windows Credential Manager keyring policy tests runnable from any host."""

from __future__ import annotations

import keyring
import pytest

from proton_safe_mcp import secrets as secrets_module


class _RecordingKeyring:
    """Record every service name touched so self-tests never displace a real credential."""

    def __init__(self) -> None:
        self.store: dict[tuple[str, str], str] = {}
        self.touched: list[tuple[str, str, str]] = []

    def get_password(self, service: str, username: str) -> str | None:
        self.touched.append(("get", service, username))
        return self.store.get((service, username))

    def set_password(self, service: str, username: str, password: str) -> None:
        self.touched.append(("set", service, username))
        self.store[(service, username)] = password

    def delete_password(self, service: str, username: str) -> None:
        self.touched.append(("delete", service, username))
        self.store.pop((service, username), None)


@pytest.fixture
def recording_keyring(monkeypatch):
    backend = _RecordingKeyring()
    backend.__class__.__module__ = "keyring.backends.Windows"
    monkeypatch.setattr(keyring, "get_keyring", lambda: backend)
    monkeypatch.setattr(keyring, "get_password", backend.get_password)
    monkeypatch.setattr(keyring, "set_password", backend.set_password)
    monkeypatch.setattr(keyring, "delete_password", backend.delete_password)
    return backend


def test_the_self_test_never_touches_the_service_holding_the_real_credential(
    as_windows, recording_keyring
):
    """Writing under the real service would make Credential Manager displace it."""
    recording_keyring.store[(secrets_module.SERVICE_NAME, "person@example.com")] = "real"

    status = secrets_module.verify_keyring_round_trip()

    assert status.state == "available"
    assert recording_keyring.store[(secrets_module.SERVICE_NAME, "person@example.com")] == "real"
    assert all(
        service != secrets_module.SERVICE_NAME for _, service, _ in recording_keyring.touched
    )


def test_the_self_test_uses_a_fresh_key_and_leaves_nothing_behind(as_windows, recording_keyring):
    secrets_module.verify_keyring_round_trip()
    first = dict(recording_keyring.store)
    accounts = {account for action, _, account in recording_keyring.touched if action == "set"}

    secrets_module.verify_keyring_round_trip()
    second = {account for action, _, account in recording_keyring.touched if action == "set"}

    assert first == {}, "the probe value is removed once it has been read back"
    assert recording_keyring.store == {}
    assert accounts != second, "each attempt uses a key of its own"
    deleted = {service for action, service, _ in recording_keyring.touched if action == "delete"}
    assert secrets_module.PROBE_SERVICE_NAME in deleted
    assert any(target.endswith(f"@{secrets_module.PROBE_SERVICE_NAME}") for target in deleted)


def test_a_backend_that_is_not_credential_manager_is_refused_on_windows(as_windows, monkeypatch):
    class FileBackend:
        def get_password(self, *_args):
            return None

    FileBackend.__module__ = "keyrings.alt.file"
    monkeypatch.setattr(keyring, "get_keyring", FileBackend)

    status = secrets_module.keyring_status()

    assert status.state == "unapproved"
    assert status.code == "KEYRING_UNAVAILABLE"
