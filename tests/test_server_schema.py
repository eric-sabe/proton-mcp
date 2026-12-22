"""MCPServer schema, read-only registration, forwarding, and audit-logging tests."""

from __future__ import annotations

import asyncio
import importlib
import io
import json
import stat
from contextlib import contextmanager
from dataclasses import replace
from email.message import EmailMessage
from pathlib import Path
from typing import Any

import pytest
from mcp.client.client import Client
from mcp.server.mcpserver import MCPServer
from pypdf import PdfWriter
from test_mail import InMemoryIMAP

import proton_safe_mcp.server as server_mod
from proton_safe_mcp import cli, config
from proton_safe_mcp.audit import AuditLogger
from proton_safe_mcp.errors import (
    BridgeError,
    ConfigurationError,
    DraftError,
    KeyringError,
    ProtonMCPError,
)
from proton_safe_mcp.mail import ProtonBridgeClient
from proton_safe_mcp.platform_services import services
from proton_safe_mcp.server import READ_TOOL_NAMES, WRITE_TOOL_NAMES, create_server

ALL_18_TOOLS = frozenset(READ_TOOL_NAMES + WRITE_TOOL_NAMES)
READ_8_TOOLS = frozenset(READ_TOOL_NAMES)
WRITE_10_TOOLS = frozenset(WRITE_TOOL_NAMES)


@pytest.fixture(autouse=True)
def _reset_pinned_settings():
    config.set_startup_settings(None)
    yield
    config.set_startup_settings(None)


def _sample_pdf_bytes() -> bytes:
    writer = PdfWriter()
    writer.add_blank_page(width=200, height=200)
    buffer = io.BytesIO()
    writer.write(buffer)
    return buffer.getvalue()


def _seed_imap_store() -> InMemoryIMAP:
    inbox_msg = EmailMessage()
    inbox_msg["From"] = "alice@example.com"
    inbox_msg["To"] = "user@example.com"
    inbox_msg["Subject"] = "Quarterly update"
    inbox_msg["Date"] = "Tue, 10 Mar 2026 12:30:00 +0000"
    inbox_msg["Message-ID"] = "<inbox-42@example.com>"
    inbox_msg.set_content("Quarterly body content")
    inbox_msg.add_attachment(
        b"line1,line2\n10,20\n",
        maintype="text",
        subtype="csv",
        filename="numbers.csv",
    )
    inbox_msg.add_attachment(
        _sample_pdf_bytes(),
        maintype="application",
        subtype="pdf",
        filename="receipt.pdf",
    )

    draft_a = EmailMessage()
    draft_a["From"] = "user@example.com"
    draft_a["To"] = "bob@example.com"
    draft_a["Subject"] = "Initial draft"
    draft_a["Message-ID"] = "<draft-update@example.com>"
    draft_a.set_content("Initial draft text")

    draft_b = EmailMessage()
    draft_b["From"] = "user@example.com"
    draft_b["To"] = "carol@example.com"
    draft_b["Subject"] = "Disposable draft"
    draft_b["Message-ID"] = "<draft-delete@example.com>"
    draft_b.set_content("Delete me")

    return InMemoryIMAP(
        {
            "INBOX": {"42": (inbox_msg.as_bytes(), ())},
            "Archive": {},
            "Drafts": {
                "10": (draft_a.as_bytes(), ("\\Draft",)),
                "11": (draft_b.as_bytes(), ("\\Draft",)),
            },
            "Sent": {},
            "Trash": {},
            "Labels/Receipts": {},
        }
    )


def _bind_fake_imap(monkeypatch: pytest.MonkeyPatch, fake_imap: InMemoryIMAP) -> None:
    @contextmanager
    def _fake_connection(_self: ProtonBridgeClient, **_kwargs: Any) -> Any:
        yield fake_imap

    monkeypatch.setattr("proton_safe_mcp.mail.ProtonBridgeClient.connection", _fake_connection)


def _read_audit_entries(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [
        json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()
    ]


def test_importing_server_module_requires_no_environment_variables(monkeypatch):
    monkeypatch.delenv("PROTON_BRIDGE_USER", raising=False)
    monkeypatch.delenv("PROTON_MCP_STATE_DIR", raising=False)
    config.set_startup_settings(None)

    reloaded = importlib.reload(server_mod)
    assert callable(reloaded.create_server)
    assert callable(reloaded.run)


def test_default_server_exposes_exact_18_strict_tools_without_send_or_path(settings):
    srv = create_server(settings)

    async def _inspect():
        async with Client(srv) as client:
            return (await client.list_tools()).tools

    tools = asyncio.run(_inspect())
    by_name = {tool.name: tool for tool in tools}
    assert set(by_name) == ALL_18_TOOLS
    assert len(tools) == 18

    for name, tool in by_name.items():
        assert "send" not in name.lower()
        assert "path" not in name.lower()
        assert tool.input_schema.get("additionalProperties") is False
        props = tool.input_schema.get("properties", {})
        for prop_name in props:
            assert "path" not in prop_name.lower()
            assert "send" not in prop_name.lower()
        assert tool.annotations is not None
        assert tool.annotations.open_world_hint is False
        if name in READ_8_TOOLS:
            assert tool.annotations.read_only_hint is True
            assert tool.annotations.destructive_hint is False
        else:
            assert tool.annotations.read_only_hint is False

    assert by_name["plan_bulk_move"].annotations.read_only_hint is True
    assert by_name["get_unsubscribe_info"].annotations.read_only_hint is True
    assert by_name["execute_bulk_move"].annotations.read_only_hint is False
    assert set(by_name["execute_bulk_move"].input_schema["properties"]) == {
        "plan_id",
        "expected_count",
    }
    assert "approve" in by_name["execute_bulk_move"].description.lower()
    assert set(by_name["undo_bulk_move"].input_schema["properties"]) == {"batch_id"}

    assert by_name["update_draft"].annotations.destructive_hint is True
    assert by_name["delete_draft"].annotations.destructive_hint is True
    assert set(by_name["create_draft"].input_schema["required"]) == {
        "to",
        "subject",
        "body_text",
    }
    assert by_name["update_draft"].input_schema["required"] == ["draft_message_id"]
    assert by_name["delete_draft"].input_schema["required"] == ["draft_message_id"]


def test_read_only_gate_omits_and_rejects_write_tools_across_all_activation_paths(
    settings, monkeypatch, tmp_path
):
    write_call_payloads: dict[str, dict[str, Any]] = {
        "save_attachment": {"uid": "42", "attachment_index": 1},
        "save_message_pdf": {"uid": "42"},
        "create_draft": {
            "to": ["bob@example.com"],
            "subject": "Blocked",
            "body_text": "Blocked body",
        },
        "update_draft": {"draft_message_id": "<draft@example.com>", "subject": "Blocked"},
        "delete_draft": {"draft_message_id": "<draft@example.com>"},
        "move_message": {"uid": "42", "source_folder": "INBOX", "target_folder": "Archive"},
        "execute_bulk_move": {"plan_id": "plan_" + ("0" * 32), "expected_count": 1},
        "undo_bulk_move": {"batch_id": "bm_" + ("0" * 24)},
        "set_flags": {"uid": "42", "read": True},
        "apply_label": {"uid": "42", "label": "Receipts"},
    }

    # 1. Explicit read_only=True keyword
    srv_kw = create_server(settings, read_only=True)
    # 2. Settings(..., read_only=True), even if read_only=False is passed
    ro_settings = replace(settings, read_only=True)
    srv_settings = create_server(ro_settings, read_only=False)
    # 3. PROTON_MCP_READ_ONLY=true via startup_settings()
    monkeypatch.setenv("PROTON_BRIDGE_USER", "user@example.com")
    monkeypatch.setenv("PROTON_MCP_STATE_DIR", str(tmp_path / "env_ro_state"))
    monkeypatch.setenv("PROTON_MCP_READ_ONLY", "true")
    srv_env = create_server()
    # 4. cli._cmd_serve(settings, read_only=True)
    captured_servers: list[tuple[MCPServer, str]] = []

    def _capture_run(self: MCPServer, transport: str = "stdio", **_kw: Any) -> None:
        captured_servers.append((self, transport))

    monkeypatch.setattr(MCPServer, "run", _capture_run)
    assert cli._cmd_serve(settings, read_only=True) == 0
    assert len(captured_servers) == 1
    srv_cli, used_transport = captured_servers[0]
    assert used_transport == "stdio"

    for srv in (srv_kw, srv_settings, srv_env, srv_cli):
        internal_names = {tool.name for tool in srv._tool_manager.list_tools()}
        assert internal_names == READ_8_TOOLS

        async def _verify_surface(target: MCPServer = srv) -> None:
            async with Client(target) as client:
                listed = {tool.name for tool in (await client.list_tools()).tools}
                assert listed == READ_8_TOOLS
                assert listed.isdisjoint(WRITE_10_TOOLS)
                for write_tool, payload in write_call_payloads.items():
                    res = await client.call_tool(write_tool, payload)
                    assert res.is_error is True
                    assert "Unknown tool" in res.content[0].text

        asyncio.run(_verify_surface())


def test_extra_arguments_are_rejected_across_all_18_tools(settings, monkeypatch):
    fake_imap = _seed_imap_store()
    _bind_fake_imap(monkeypatch, fake_imap)
    srv = create_server(settings)

    valid_base_args: dict[str, dict[str, Any]] = {
        "list_folders": {},
        "search_messages": {"folder": "INBOX"},
        "get_message": {"uid": "42"},
        "get_thread": {"uid": "42"},
        "list_attachments": {"uid": "42"},
        "get_attachment_text": {"uid": "42", "attachment_index": 0},
        "plan_bulk_move": {"target_folder": "Archive", "from_addresses": ["alice@example.com"]},
        "get_unsubscribe_info": {"uid": "42"},
        "save_attachment": {"uid": "42", "attachment_index": 1},
        "save_message_pdf": {"uid": "42"},
        "create_draft": {
            "to": ["bob@example.com"],
            "subject": "Hello",
            "body_text": "Draft text",
        },
        "update_draft": {
            "draft_message_id": "<draft-update@example.com>",
            "subject": "Revised",
        },
        "delete_draft": {"draft_message_id": "<draft-delete@example.com>"},
        "move_message": {"uid": "42", "source_folder": "INBOX", "target_folder": "Archive"},
        "execute_bulk_move": {"plan_id": "plan_" + ("0" * 32), "expected_count": 1},
        "undo_bulk_move": {"batch_id": "bm_" + ("0" * 24)},
        "set_flags": {"uid": "42", "read": True},
        "apply_label": {"uid": "42", "label": "Receipts"},
    }
    assert set(valid_base_args) == ALL_18_TOOLS

    async def _reject_extras() -> None:
        async with Client(srv) as client:
            for tool_name, base_args in valid_base_args.items():
                bad_args = {**base_args, "unexpected_extra_field": "forbidden"}
                res = await client.call_tool(tool_name, bad_args)
                assert res.is_error is True, f"{tool_name} accepted unexpected_extra_field"
                assert "extra_forbidden" in res.content[0].text

    asyncio.run(_reject_extras())
    assert _read_audit_entries(settings.audit_log_path) == []


def test_all_12_tools_forward_operations_and_record_redacted_0600_audit_entries_on_success(
    settings, monkeypatch
):
    fake_imap = _seed_imap_store()
    _bind_fake_imap(monkeypatch, fake_imap)
    srv = create_server(settings)
    redacted_create_body = "CONFIDENTIAL_DRAFT_BODY_CREATE_9911"
    redacted_revision_body = "CONFIDENTIAL_DRAFT_BODY_UPDATE_2233"

    async def _exercise_all() -> dict[str, Any]:
        outputs: dict[str, Any] = {}
        async with Client(srv) as client:
            r_folders = await client.call_tool("list_folders", {})
            assert not r_folders.is_error
            outputs["list_folders"] = r_folders.structured_content

            r_search = await client.call_tool(
                "search_messages",
                {"folder": "INBOX", "query": "Quarterly", "limit": 5},
            )
            assert not r_search.is_error
            outputs["search_messages"] = r_search.structured_content

            r_msg = await client.call_tool(
                "get_message",
                {"uid": "42", "folder": "INBOX", "max_chars": 2_000},
            )
            assert not r_msg.is_error
            outputs["get_message"] = r_msg.structured_content

            r_thread = await client.call_tool(
                "get_thread",
                {
                    "uid": "42",
                    "folder": "INBOX",
                    "max_messages": 10,
                    "max_chars_per_message": 2_000,
                    "max_total_chars": 10_000,
                },
            )
            assert not r_thread.is_error
            outputs["get_thread"] = r_thread.structured_content

            r_atts = await client.call_tool(
                "list_attachments",
                {"uid": "42", "folder": "INBOX"},
            )
            assert not r_atts.is_error
            outputs["list_attachments"] = r_atts.structured_content

            r_att_text = await client.call_tool(
                "get_attachment_text",
                {
                    "uid": "42",
                    "attachment_index": 0,
                    "folder": "INBOX",
                    "max_chars": 1_000,
                    "max_pages": 5,
                },
            )
            assert not r_att_text.is_error
            outputs["get_attachment_text"] = r_att_text.structured_content

            r_unsub = await client.call_tool(
                "get_unsubscribe_info",
                {"uid": "42", "folder": "INBOX"},
            )
            assert not r_unsub.is_error
            outputs["get_unsubscribe_info"] = r_unsub.structured_content

            r_save_att = await client.call_tool(
                "save_attachment",
                {"uid": "42", "attachment_index": 1, "folder": "INBOX"},
            )
            assert not r_save_att.is_error
            outputs["save_attachment"] = r_save_att.structured_content

            r_save_msg = await client.call_tool(
                "save_message_pdf",
                {"uid": "42", "folder": "INBOX", "max_chars": 5_000, "max_pages": 10},
            )
            assert not r_save_msg.is_error
            outputs["save_message_pdf"] = r_save_msg.structured_content

            r_create = await client.call_tool(
                "create_draft",
                {
                    "to": ["recipient@example.com"],
                    "cc": ["cc@example.com"],
                    "bcc": ["bcc@example.com"],
                    "from_address": "ALIAS@example.com",
                    "subject": "Draft subject",
                    "body_text": redacted_create_body,
                },
            )
            assert not r_create.is_error
            outputs["create_draft"] = r_create.structured_content

            r_update = await client.call_tool(
                "update_draft",
                {
                    "draft_message_id": "<draft-update@example.com>",
                    "subject": "Updated subject",
                    "body_text": redacted_revision_body,
                },
            )
            assert not r_update.is_error
            outputs["update_draft"] = r_update.structured_content

            r_delete = await client.call_tool(
                "delete_draft",
                {"draft_message_id": "<draft-delete@example.com>"},
            )
            assert not r_delete.is_error
            outputs["delete_draft"] = r_delete.structured_content

            r_flags = await client.call_tool(
                "set_flags",
                {"uid": "42", "folder": "INBOX", "read": True, "starred": True},
            )
            assert not r_flags.is_error
            outputs["set_flags"] = r_flags.structured_content

            r_label = await client.call_tool(
                "apply_label",
                {"uid": "42", "label": "Receipts", "folder": "INBOX"},
            )
            assert not r_label.is_error
            outputs["apply_label"] = r_label.structured_content

            r_move = await client.call_tool(
                "move_message",
                {"uid": "42", "source_folder": "INBOX", "target_folder": "Archive"},
            )
            assert not r_move.is_error
            outputs["move_message"] = r_move.structured_content

            bulk_msg = EmailMessage()
            bulk_msg["From"] = "newsletter@example.com"
            bulk_msg["To"] = "user@example.com"
            bulk_msg["Subject"] = "Weekly digest"
            bulk_msg["Date"] = "Wed, 11 Mar 2026 10:00:00 +0000"
            bulk_msg["Message-ID"] = "<bulk-55@example.com>"
            bulk_msg.set_content("Digest")
            fake_imap.mailboxes["INBOX"]["55"] = (bulk_msg.as_bytes(), ())

            r_plan = await client.call_tool(
                "plan_bulk_move",
                {
                    "source_folder": "INBOX",
                    "target_folder": "Archive",
                    "from_addresses": ["newsletter@example.com"],
                },
            )
            assert not r_plan.is_error
            outputs["plan_bulk_move"] = r_plan.structured_content

            r_exec = await client.call_tool(
                "execute_bulk_move",
                {
                    "plan_id": outputs["plan_bulk_move"]["plan_id"],
                    "expected_count": 1,
                },
            )
            assert not r_exec.is_error
            outputs["execute_bulk_move"] = r_exec.structured_content

            r_undo = await client.call_tool(
                "undo_bulk_move",
                {"batch_id": outputs["execute_bulk_move"]["batch_id"]},
            )
            assert not r_undo.is_error
            outputs["undo_bulk_move"] = r_undo.structured_content

        return outputs

    # Add append support onto fake_imap for create_draft and update_draft.
    def _append(folder: str, flags: str, _dt: object, payload: bytes) -> tuple[str, list[bytes]]:
        uid_str = str(fake_imap.next_uid)
        fake_imap.next_uid += 1
        fake_imap.mailboxes[folder][uid_str] = (
            payload,
            tuple(flags.strip("()").split()),
        )
        return "OK", [b"APPEND completed"]

    fake_imap.append = _append  # type: ignore[attr-defined]

    outputs = asyncio.run(_exercise_all())

    assert "INBOX" in outputs["list_folders"]["result"]
    assert outputs["search_messages"]["returned_count"] == 1
    assert outputs["get_message"]["uid"] == "42"
    assert outputs["get_thread"]["returned_count"] == 1
    assert outputs["list_attachments"]["attachment_count"] == 2
    assert "10,20" in outputs["get_attachment_text"]["content"]
    assert outputs["save_attachment"]["saved"] is True
    assert Path(outputs["save_attachment"]["saved_path"]).is_file()
    assert outputs["save_message_pdf"]["saved"] is True
    assert Path(outputs["save_message_pdf"]["saved_path"]).is_file()
    assert outputs["create_draft"]["from"] == "alias@example.com"
    assert outputs["create_draft"]["sent"] is False
    assert outputs["update_draft"]["updated"] is True
    assert outputs["update_draft"]["sent"] is False
    assert outputs["delete_draft"]["moved_to"] == "Trash"
    assert outputs["set_flags"]["read"] is True
    assert outputs["apply_label"]["label_mailbox"] == "Labels/Receipts"
    assert outputs["move_message"]["moved"] is True
    assert outputs["get_unsubscribe_info"]["uid"] == "42"
    assert outputs["plan_bulk_move"]["planned_count"] == 1
    assert outputs["execute_bulk_move"]["moved"] == 1
    assert outputs["undo_bulk_move"]["restored"] == 1

    raw_audit = settings.audit_log_path.read_text(encoding="utf-8")
    assert redacted_create_body not in raw_audit
    assert redacted_revision_body not in raw_audit
    if services().name == "posix":
        assert stat.S_IMODE(settings.audit_log_path.stat().st_mode) == 0o600

    records = _read_audit_entries(settings.audit_log_path)
    assert len(records) == 18
    assert [entry["tool"] for entry in records] == [
        "list_folders",
        "search_messages",
        "get_message",
        "get_thread",
        "list_attachments",
        "get_attachment_text",
        "get_unsubscribe_info",
        "save_attachment",
        "save_message_pdf",
        "create_draft",
        "update_draft",
        "delete_draft",
        "set_flags",
        "apply_label",
        "move_message",
        "plan_bulk_move",
        "execute_bulk_move",
        "undo_bulk_move",
    ]
    assert all(entry["status"] == "ok" for entry in records)
    assert all("error_code" not in entry for entry in records)
    create_entry = next(entry for entry in records if entry["tool"] == "create_draft")
    assert create_entry["arguments"]["body_text"] == {
        "redacted": True,
        "chars": len(redacted_create_body),
    }
    update_entry = next(entry for entry in records if entry["tool"] == "update_draft")
    assert update_entry["arguments"]["body_text"] == {
        "redacted": True,
        "chars": len(redacted_revision_body),
    }


def test_all_12_tools_record_error_audit_entries_with_redacted_body_on_failure(
    settings, monkeypatch
):
    fake_imap = InMemoryIMAP({"INBOX": {}, "Drafts": {}, "Trash": {}})
    _bind_fake_imap(monkeypatch, fake_imap)
    srv = create_server(settings)
    failing_draft_body = "FAILING_DRAFT_SECRET_BODY_4455"
    failing_update_body = "FAILING_UPDATE_SECRET_BODY_6677"

    failure_calls: list[tuple[str, dict[str, Any], str]] = [
        ("search_messages", {"folder": "Missing"}, "BRIDGE_ERROR"),
        ("get_message", {"uid": "999", "folder": "INBOX"}, "BRIDGE_ERROR"),
        ("get_thread", {"uid": "999", "folder": "INBOX"}, "BRIDGE_ERROR"),
        ("list_attachments", {"uid": "999", "folder": "INBOX"}, "BRIDGE_ERROR"),
        (
            "get_attachment_text",
            {"uid": "999", "attachment_index": 0, "folder": "INBOX"},
            "BRIDGE_ERROR",
        ),
        (
            "plan_bulk_move",
            {
                "source_folder": "All Mail",
                "target_folder": "Archive",
                "from_addresses": ["alice@example.com"],
            },
            "BULK_SOURCE_FORBIDDEN",
        ),
        (
            "get_unsubscribe_info",
            {"uid": "999", "folder": "INBOX"},
            "BRIDGE_ERROR",
        ),
        (
            "save_attachment",
            {"uid": "999", "attachment_index": 0, "folder": "INBOX"},
            "BRIDGE_ERROR",
        ),
        (
            "save_message_pdf",
            {"uid": "999", "folder": "INBOX"},
            "BRIDGE_ERROR",
        ),
        (
            "create_draft",
            {
                "to": ["bob@example.com"],
                "subject": "Re: Thread",
                "body_text": failing_draft_body,
                "reply_to_uid": "42",
                "reply_to_message_id": "<parent@example.com>",
            },
            "reply_threading_unsupported",
        ),
        (
            "update_draft",
            {
                "draft_message_id": "<missing@example.com>",
                "body_text": failing_update_body,
            },
            "DRAFT_ERROR",
        ),
        ("delete_draft", {"draft_message_id": "<missing@example.com>"}, "BRIDGE_ERROR"),
        (
            "move_message",
            {"uid": "1", "source_folder": "INBOX", "target_folder": "INBOX"},
            "BRIDGE_ERROR",
        ),
        (
            "execute_bulk_move",
            {"plan_id": "plan_" + ("0" * 32), "expected_count": 1},
            "PLAN_UNKNOWN",
        ),
        (
            "undo_bulk_move",
            {"batch_id": "bm_" + ("0" * 24)},
            "BATCH_UNKNOWN",
        ),
        ("set_flags", {"uid": "1", "folder": "INBOX"}, "BRIDGE_ERROR"),
        ("apply_label", {"uid": "1", "label": "Nonexistent", "folder": "INBOX"}, "BRIDGE_ERROR"),
    ]

    async def _run_failures() -> None:
        async with Client(srv) as client:
            for tool_name, payload, _code in failure_calls:
                res = await client.call_tool(tool_name, payload)
                assert res.is_error is True, f"{tool_name} was expected to fail"

    asyncio.run(_run_failures())

    # Now fail list_folders via BridgeError with an explicit error code.
    def _fail_list_folders(_self: ProtonBridgeClient) -> list[str]:
        raise BridgeError("Proton Bridge connection failed", code="BRIDGE_UNREACHABLE")

    monkeypatch.setattr("proton_safe_mcp.mail.ProtonBridgeClient.list_folders", _fail_list_folders)

    async def _run_list_failure() -> None:
        async with Client(srv) as client:
            res = await client.call_tool("list_folders", {})
            assert res.is_error is True
            assert "Proton Bridge connection failed" in res.content[0].text

    asyncio.run(_run_list_failure())

    raw_audit = settings.audit_log_path.read_text(encoding="utf-8")
    assert failing_draft_body not in raw_audit
    assert failing_update_body not in raw_audit

    records = _read_audit_entries(settings.audit_log_path)
    assert len(records) == 18
    assert {entry["tool"] for entry in records} == ALL_18_TOOLS
    assert all(entry["status"] == "error" for entry in records)
    expected_codes = {name: code for name, _payload, code in failure_calls}
    expected_codes["list_folders"] = "BRIDGE_UNREACHABLE"
    for entry in records:
        assert entry["error_code"] == expected_codes[entry["tool"]]


@pytest.mark.parametrize(
    ("raised_exc", "expected_code", "expected_text"),
    [
        (ConfigurationError("bad config"), "CONFIG_ERROR", "bad config"),
        (DraftError("bad draft"), "DRAFT_ERROR", "bad draft"),
        (KeyringError("locked keyring"), "KEYRING_ERROR", "locked keyring"),
        (BridgeError("bridge fault"), "BRIDGE_ERROR", "bridge fault"),
        (ProtonMCPError("generic domain error"), "PROTON_MCP_ERROR", "generic domain error"),
        (RuntimeError("raw crash detail"), "INTERNAL_ERROR", "Internal tool failure"),
    ],
)
def test_audited_wrapper_maps_domain_and_unexpected_errors_to_stable_codes(
    settings, monkeypatch, raised_exc, expected_code, expected_text
):
    def _boom(_self: ProtonBridgeClient) -> list[str]:
        raise raised_exc

    monkeypatch.setattr("proton_safe_mcp.mail.ProtonBridgeClient.list_folders", _boom)
    srv = create_server(settings)

    async def _call() -> str:
        async with Client(srv) as client:
            res = await client.call_tool("list_folders", {})
            assert res.is_error is True
            return res.content[0].text

    text = asyncio.run(_call())
    assert expected_text in text
    assert "raw crash detail" not in text
    entries = _read_audit_entries(settings.audit_log_path)
    assert len(entries) == 1
    assert entries[0]["status"] == "error"
    assert entries[0]["error_code"] == expected_code


def test_audit_log_write_failure_fails_closed_on_success_and_error_paths(settings, monkeypatch):
    def _broken_record(_self: AuditLogger, **_kwargs: Any) -> None:
        raise OSError("disk full at /private/audit/path")

    monkeypatch.setattr("proton_safe_mcp.audit.AuditLogger.record", _broken_record)
    monkeypatch.setattr(
        "proton_safe_mcp.mail.ProtonBridgeClient.list_folders", lambda _self: ["INBOX"]
    )
    srv_ok = create_server(settings)

    async def _call_ok_with_broken_audit() -> str:
        async with Client(srv_ok) as client:
            res = await client.call_tool("list_folders", {})
            assert res.is_error is True
            return res.content[0].text

    ok_err = asyncio.run(_call_ok_with_broken_audit())
    assert "Audit log write failed" in ok_err
    assert "/private/audit/path" not in ok_err

    def _fail_bridge(_self: ProtonBridgeClient) -> list[str]:
        raise BridgeError("Proton Bridge login failed", code="BRIDGE_AUTH_FAILED")

    monkeypatch.setattr("proton_safe_mcp.mail.ProtonBridgeClient.list_folders", _fail_bridge)
    srv_err = create_server(settings)

    async def _call_err_with_broken_audit() -> str:
        async with Client(srv_err) as client:
            res = await client.call_tool("list_folders", {})
            assert res.is_error is True
            return res.content[0].text

    err_text = asyncio.run(_call_err_with_broken_audit())
    assert "Audit log write failed" in err_text
    assert "/private/audit/path" not in err_text
