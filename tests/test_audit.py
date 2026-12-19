"""Redacted append-only JSONL audit logging tests."""

from __future__ import annotations

import datetime
import json
import stat
from pathlib import Path

import pytest

from proton_safe_mcp.audit import AuditLogger, redact_arguments
from proton_safe_mcp.platform_services import PrivacyError, services


def test_redact_arguments_preserves_safe_metadata_and_redacts_secrets_and_bodies():
    raw = {
        "folder": "INBOX",
        "uid": "42",
        "query": "invoice",
        "to": ["alice@example.com"],
        "cc": ["bob@example.com"],
        "bcc": [],
        "subject": "Quarterly report",
        "limit": 20,
        "read": True,
        "starred": False,
        "label": "Finance",
        "draft_message_id": "<draft-1@draft.proton-safe.invalid>",
        "attachment_index": 0,
        "body_text": "Confidential message body",
        "BODY": "Uppercase body key",
        "content": "Extracted PDF text",
        "password": "bridge-imap-password",
        "Secret": "raw-secret",
        "TOKEN": "single-use-token",
        "data_base64": "YWJjZA==",
        "quoted_body": "> quoted secret",
        "bridge_password": "another-password",
        "client_secret": b"binary-secret",
        "attachment_token": 12345,
        "optional_body": None,
        "nested": {"inner_token": "hidden", "safe_count": 3},
    }

    redacted = redact_arguments(raw)

    assert redacted["folder"] == "INBOX"
    assert redacted["uid"] == "42"
    assert redacted["query"] == "invoice"
    assert redacted["to"] == ["alice@example.com"]
    assert redacted["cc"] == ["bob@example.com"]
    assert redacted["bcc"] == []
    assert redacted["subject"] == "Quarterly report"
    assert redacted["limit"] == 20
    assert redacted["read"] is True
    assert redacted["starred"] is False
    assert redacted["label"] == "Finance"
    assert redacted["draft_message_id"] == "<draft-1@draft.proton-safe.invalid>"
    assert redacted["attachment_index"] == 0

    assert redacted["body_text"] == {"redacted": True, "chars": len("Confidential message body")}
    assert redacted["BODY"] == {"redacted": True, "chars": len("Uppercase body key")}
    assert redacted["content"] == {"redacted": True, "chars": len("Extracted PDF text")}
    assert redacted["password"] == {"redacted": True, "chars": len("bridge-imap-password")}
    assert redacted["Secret"] == {"redacted": True, "chars": len("raw-secret")}
    assert redacted["TOKEN"] == {"redacted": True, "chars": len("single-use-token")}
    assert redacted["data_base64"] == {"redacted": True, "chars": len("YWJjZA==")}
    assert redacted["quoted_body"] == {"redacted": True, "chars": len("> quoted secret")}
    assert redacted["bridge_password"] == {"redacted": True, "chars": len("another-password")}
    assert redacted["client_secret"] == {"redacted": True}
    assert redacted["attachment_token"] == {"redacted": True}
    assert redacted["optional_body"] is None
    assert redacted["nested"] == {
        "inner_token": {"redacted": True, "chars": len("hidden")},
        "safe_count": 3,
    }

    serialized = json.dumps(redacted)
    for forbidden in (
        "Confidential message body",
        "Uppercase body key",
        "Extracted PDF text",
        "bridge-imap-password",
        "raw-secret",
        "single-use-token",
        "YWJjZA==",
        "quoted secret",
        "another-password",
        "hidden",
    ):
        assert forbidden not in serialized


def test_audit_logger_creates_private_file_and_appends_compact_jsonl(tmp_path: Path):
    log_path = tmp_path / "state" / "audit.jsonl"
    logger = AuditLogger(log_path)

    logger.record(
        tool="create_draft",
        arguments={
            "to": ["recipient@example.com"],
            "subject": "Hello",
            "body_text": "Private draft text that must never hit disk",
        },
        status="ok",
    )
    logger.record(
        tool="delete_draft",
        arguments={"draft_message_id": "<missing@draft.proton-safe.invalid>"},
        status="error",
        error_code="DRAFT_NOT_FOUND",
    )

    raw_text = log_path.read_text(encoding="utf-8")
    assert "Private draft text that must never hit disk" not in raw_text

    lines = raw_text.splitlines()
    assert len(lines) == 2
    assert raw_text.endswith("\n")

    first = json.loads(lines[0])
    second = json.loads(lines[1])

    parsed_ts = datetime.datetime.fromisoformat(first["timestamp"])
    assert parsed_ts.tzinfo is not None
    assert first["tool"] == "create_draft"
    assert first["status"] == "ok"
    assert "error_code" not in first
    assert first["arguments"] == {
        "to": ["recipient@example.com"],
        "subject": "Hello",
        "body_text": {"redacted": True, "chars": 43},
    }

    assert second["tool"] == "delete_draft"
    assert second["status"] == "error"
    assert second["error_code"] == "DRAFT_NOT_FOUND"
    assert second["arguments"] == {
        "draft_message_id": "<missing@draft.proton-safe.invalid>",
    }

    if services().name == "posix":
        assert stat.S_IMODE(log_path.stat().st_mode) == 0o600
        assert stat.S_IMODE(log_path.parent.stat().st_mode) == 0o700


@pytest.mark.posix_only
def test_audit_logger_refuses_symlinks_and_world_readable_log_files(tmp_path: Path):
    state_dir = tmp_path / "state"
    services().ensure_private_directory(state_dir)

    outside = tmp_path / "outside.jsonl"
    outside.write_text("", encoding="utf-8")
    outside.chmod(0o600)

    symlink_log = state_dir / "symlink_audit.jsonl"
    symlink_log.symlink_to(outside)

    with pytest.raises(PrivacyError):
        AuditLogger(symlink_log).record(
            tool="list_folders",
            arguments={},
            status="ok",
        )
    assert outside.read_text(encoding="utf-8") == ""

    shared_log = state_dir / "audit.jsonl"
    logger = AuditLogger(shared_log)
    logger.record(tool="list_folders", arguments={}, status="ok")
    before = shared_log.read_text(encoding="utf-8")

    shared_log.chmod(0o644)
    with pytest.raises(PrivacyError):
        logger.record(tool="search_messages", arguments={"query": "x"}, status="ok")
    assert shared_log.read_text(encoding="utf-8") == before
