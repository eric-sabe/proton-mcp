from __future__ import annotations

import keyring
import keyring.backend
import pytest

from proton_safe_mcp import secrets as secrets_module
from proton_safe_mcp.errors import ConfigurationError, KeyringError


def test_store_and_retrieve_round_trip(fake_keyring):
    secrets_module.store_bridge_password("user@example.com", "bridge-generated")
    assert secrets_module.get_bridge_password("user@example.com") == "bridge-generated"


def test_empty_password_is_rejected(fake_keyring):
    with pytest.raises(ConfigurationError, match="empty"):
        secrets_module.store_bridge_password("user@example.com", "")


def test_missing_password_raises_actionable_error(fake_keyring):
    with pytest.raises(ConfigurationError, match="setup") as caught:
        secrets_module.get_bridge_password("user@example.com")
    assert caught.value.code == "CREDENTIAL_MISSING"


@pytest.mark.parametrize("secret_var", ["PROTON_BRIDGE_PASSWORD", "PROTON_BRIDGE_PASS"])
def test_environment_password_is_forbidden_even_when_allow_environment_true(
    fake_keyring, monkeypatch, secret_var
):
    secrets_module.store_bridge_password("user@example.com", "keyring-value")
    monkeypatch.setenv(secret_var, "env-secret-value")

    with pytest.raises(ConfigurationError) as caught:
        secrets_module.get_bridge_password("user@example.com", allow_environment=True)
    assert caught.value.code == "ENV_SECRET_FORBIDDEN"
    assert "env-secret-value" not in str(caught.value)


def test_unapproved_keyring_is_rejected_on_read_and_write(monkeypatch):
    class PlainFileKeyring(keyring.backend.KeyringBackend):
        priority = 1  # type: ignore[assignment]

        def get_password(self, service, username):
            return "plaintext-file-secret"

        def set_password(self, service, username, password):
            return None

        def delete_password(self, service, username):
            return None

    PlainFileKeyring.__module__ = "keyrings.alt.file"
    backend = PlainFileKeyring()
    monkeypatch.setattr(keyring, "get_keyring", lambda: backend)

    with pytest.raises(KeyringError) as read_exc:
        secrets_module.get_bridge_password("user@example.com")
    assert read_exc.value.code == "KEYRING_UNAVAILABLE"

    with pytest.raises(KeyringError) as write_exc:
        secrets_module.store_bridge_password("user@example.com", "bridge-generated")
    assert write_exc.value.code == "KEYRING_UNAVAILABLE"
