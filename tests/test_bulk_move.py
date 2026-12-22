"""Tests for bulk move planning, execution, undo, unsubscribe inspection, and Date sorting."""

from __future__ import annotations

import asyncio
import imaplib
import json
import socket
import stat
import urllib.request
from contextlib import contextmanager
from email.message import EmailMessage
from typing import Any

import pytest
from mcp.client.client import Client
from test_mail import InMemoryIMAP, _pin_cert

from proton_safe_mcp.bulk_move import BulkMovePlanStore
from proton_safe_mcp.errors import BridgeError
from proton_safe_mcp.mail import ProtonBridgeClient
from proton_safe_mcp.platform_services import services
from proton_safe_mcp.server import create_server


def _build_msg(
    *,
    from_hdr: str,
    subject: str,
    date: str | None = "Mon, 15 Dec 2026 12:00:00 +0000",
    message_id: str | None = None,
    list_unsubscribe: str | None = None,
    list_unsubscribe_post: str | None = None,
    auth_results: str | None = None,
) -> bytes:
    msg = EmailMessage()
    msg["From"] = from_hdr
    msg["To"] = "user@example.com"
    msg["Subject"] = subject
    if date is not None:
        msg["Date"] = date
    if message_id is not None:
        msg["Message-ID"] = message_id
    if list_unsubscribe is not None:
        msg["List-Unsubscribe"] = list_unsubscribe
    if list_unsubscribe_post is not None:
        msg["List-Unsubscribe-Post"] = list_unsubscribe_post
    if auth_results is not None:
        msg["Authentication-Results"] = auth_results
    msg.set_content(f"Body for {subject}")
    return msg.as_bytes()


def _client_for(
    settings: Any,
    fake_imap: InMemoryIMAP,
    *,
    plan_store: BulkMovePlanStore | None = None,
) -> ProtonBridgeClient:
    client = ProtonBridgeClient(settings, bulk_plan_store=plan_store)

    @contextmanager
    def _fake_connection(**_kwargs: Any) -> Any:
        yield fake_imap

    client.connection = _fake_connection  # type: ignore[method-assign]
    return client


def test_post_login_capability_refresh_discovers_move_and_uidplus(monkeypatch, settings):
    pinned_sock = _pin_cert(settings)

    class PostLoginCapIMAP:
        error = imaplib.IMAP4.error
        # Pre-login capabilities lack MOVE and UIDPLUS, matching live Proton Bridge.
        capabilities: tuple[str, ...] = ("AUTH=PLAIN", "ID", "IDLE", "IMAP4REV1", "STARTTLS")

        def __init__(self, host: str, port: int, timeout: int) -> None:
            assert (host, port, timeout) == ("127.0.0.1", 1143, 30)
            self.sock = pinned_sock

        def starttls(self, ssl_context: Any) -> tuple[str, list[bytes]]:
            assert ssl_context is not None
            return "OK", [b"TLS active"]

        def login(self, _user: str, _pw: str) -> tuple[str, list[bytes]]:
            return "OK", [b"Logged in"]

        def capability(self) -> tuple[str, list[bytes]]:
            return "OK", [b"AUTH=PLAIN ID IDLE IMAP4rev1 MOVE STARTTLS UIDPLUS UNSELECT"]

        def noop(self) -> tuple[str, list[bytes]]:
            assert "MOVE" in self.capabilities
            assert "UIDPLUS" in self.capabilities
            return "OK", [b"NOOP"]

        def logout(self) -> tuple[str, list[bytes]]:
            return "BYE", [b"Logged out"]

    monkeypatch.setattr("proton_safe_mcp.mail.imaplib.IMAP4", PostLoginCapIMAP)
    monkeypatch.setattr("proton_safe_mcp.mail.get_bridge_password", lambda *_a, **_kw: "pw")
    ProtonBridgeClient(settings).probe()


def test_search_messages_sorts_by_date_header_then_internaldate_then_uid_before_limit(settings):
    # Simulates migrated July-November mail having higher UIDs and newer INTERNALDATE than
    # genuine December mail, plus undated messages falling back to INTERNALDATE and UID.
    mailboxes = {
        "INBOX": {
            "10": (
                _build_msg(
                    from_hdr="dec@example.com",
                    subject="Genuine December mail",
                    date="Sat, 19 Dec 2026 09:00:00 +0000",
                    message_id="<dec@example.com>",
                ),
                (),
            ),
            "2300": (
                _build_msg(
                    from_hdr="jul@example.com",
                    subject="Migrated July mail with high UID",
                    date="Fri, 10 Jul 2026 16:39:02 +0000",
                    message_id="<jul@example.com>",
                ),
                (),
            ),
            "2301": (
                _build_msg(
                    from_hdr="nov@example.com",
                    subject="Migrated November mail with high UID",
                    date="Sun, 15 Nov 2026 12:00:00 +0000",
                    message_id="<nov@example.com>",
                ),
                (),
            ),
            "50": (
                _build_msg(
                    from_hdr="nohdr@example.com",
                    subject="Missing Date header uses INTERNALDATE",
                    date=None,
                    message_id="<idate@example.com>",
                ),
                (),
            ),
            "5": (
                _build_msg(
                    from_hdr="tie1@example.com",
                    subject="Same Date tie low UID",
                    date="Wed, 01 Oct 2026 00:00:00 +0000",
                ),
                (),
            ),
            "99": (
                _build_msg(
                    from_hdr="tie2@example.com",
                    subject="Same Date tie high UID",
                    date="Wed, 01 Oct 2026 00:00:00 +0000",
                ),
                (),
            ),
        }
    }
    fake = InMemoryIMAP(mailboxes)
    # Give migrated July/Nov messages a December migration INTERNALDATE that must NOT override Date.
    fake.internaldates[("INBOX", "2300")] = "21-Dec-2026 00:00:00 +0000"
    fake.internaldates[("INBOX", "2301")] = "21-Dec-2026 00:00:00 +0000"
    # Message 50 has no Date header, so it falls back to INTERNALDATE (Dec 18, 2nd place).
    fake.internaldates[("INBOX", "50")] = "18-Dec-2026 15:00:00 +0000"

    client = _client_for(settings, fake)
    top3 = client.search_messages(folder="INBOX", limit=3)
    assert top3["total_matches"] == 6
    assert top3["truncated"] is True
    assert [m["uid"] for m in top3["messages"]] == ["10", "50", "2301"]

    all6 = client.search_messages(folder="INBOX", limit=10)
    assert [m["uid"] for m in all6["messages"]] == ["10", "50", "2301", "99", "5", "2300"]
    # Every message remained unread.
    assert all(m["unread"] is True for m in all6["messages"])


def test_display_name_spoofing_and_lookalike_domains_do_not_match(settings):
    mailboxes = {
        "INBOX": {
            # Display name contains target@example.com, real addr is attacker@other.org
            "1": (
                _build_msg(
                    from_hdr='"target@example.com" <attacker@other.org>',
                    subject="Display spoof 1",
                ),
                (),
            ),
            # RFC 2047 encoded display name trying to smuggle target@example.com
            "2": (
                _build_msg(
                    from_hdr="=?utf-8?q?target=40example.com?= <attacker@other.org>",
                    subject="Display spoof 2",
                ),
                (),
            ),
            # Lookalike suffix domain notexample.com must NOT match @example.com
            "3": (
                _build_msg(
                    from_hdr="News <news@notexample.com>",
                    subject="Lookalike domain",
                ),
                (),
            ),
            # Exact domain match
            "4": (
                _build_msg(
                    from_hdr="Alerts <alerts@example.com>",
                    subject="Exact domain match",
                ),
                (),
            ),
            # Subdomain match for @example.com
            "5": (
                _build_msg(
                    from_hdr="Digest <digest@mail.sub.example.com>",
                    subject="Subdomain match",
                ),
                (),
            ),
            # Exact full address match on a second filter entry
            "6": (
                _build_msg(
                    from_hdr="Specific <specific@vendor.org>",
                    subject="Exact address match",
                ),
                (),
            ),
            # Different user at vendor.org must NOT match exact specific@vendor.org
            "7": (
                _build_msg(
                    from_hdr="Other <other@vendor.org>",
                    subject="Other address at vendor.org",
                ),
                (),
            ),
        },
        "Archive": {},
    }
    fake = InMemoryIMAP(mailboxes)
    client = _client_for(settings, fake)

    plan = client.plan_bulk_move(
        source_folder="INBOX",
        target_folder="Archive",
        from_addresses=["@example.com", "specific@vendor.org"],
    )
    assert plan["total_matches"] == 3
    assert plan["planned_count"] == 3
    assert [s["uid"] for s in plan["samples"]] == ["4", "5", "6"]
    assert plan["counts_per_sender"] == {
        "alerts@example.com": 1,
        "digest@mail.sub.example.com": 1,
        "specific@vendor.org": 1,
    }


@pytest.mark.parametrize(
    "forbidden_source",
    ["All Mail", "Starred", "Trash", "Drafts", "Sent", "Labels/Tax", "all mail"],
)
def test_plan_bulk_move_refuses_forbidden_source_folders(settings, forbidden_source):
    fake = InMemoryIMAP(
        {
            "INBOX": {},
            "All Mail": {},
            "all mail": {},
            "Starred": {},
            "Trash": {},
            "Drafts": {},
            "Sent": {},
            "Labels/Tax": {},
            "Archive": {},
        }
    )
    with pytest.raises(BridgeError) as exc_info:
        _client_for(settings, fake).plan_bulk_move(
            source_folder=forbidden_source,
            target_folder="Archive",
            from_addresses=["@example.com"],
        )
    assert exc_info.value.code == "BULK_SOURCE_FORBIDDEN"


@pytest.mark.parametrize(
    ("bad_target", "expected_code"),
    [
        ("INBOX", "BULK_TARGET_FORBIDDEN"),
        ("Spam", "BULK_TARGET_FORBIDDEN"),
        ("All Mail", "BULK_TARGET_FORBIDDEN"),
        ("Labels/Receipts", "BULK_TARGET_FORBIDDEN"),
        ("Folders/   ", "BULK_TARGET_FORBIDDEN"),
        ("Folders/DoesNotExist", "MAILBOX_NOT_FOUND"),
    ],
)
def test_plan_bulk_move_validates_target_folders(settings, bad_target, expected_code):
    fake = InMemoryIMAP(
        {
            "INBOX": {},
            "Spam": {},
            "All Mail": {},
            "Labels/Receipts": {},
            "Archive": {},
            "Trash": {},
            "Folders/Receipts": {},
        }
    )
    with pytest.raises(BridgeError) as exc_info:
        _client_for(settings, fake).plan_bulk_move(
            source_folder="INBOX",
            target_folder=bad_target,
            from_addresses=["@example.com"],
        )
    assert exc_info.value.code == expected_code


def test_plan_bulk_move_excludes_starred_by_default_and_checks_subject_date_unread_filters(
    settings,
):
    mailboxes = {
        "Folders/Triage": {
            "1": (
                _build_msg(
                    from_hdr="news@example.com",
                    subject="Weekly Digest: Engineering",
                    date="Wed, 10 Jul 2026 08:00:00 +0000",
                    message_id="<m1@example.com>",
                ),
                (),
            ),
            # Starred message matching all filters; skipped and counted when include_starred=False
            "2": (
                _build_msg(
                    from_hdr="news@example.com",
                    subject="Weekly Digest: Important",
                    date="Thu, 11 Jul 2026 08:00:00 +0000",
                    message_id="<m2@example.com>",
                ),
                ("\\Flagged",),
            ),
            # Excluded by subject_excludes_any
            "3": (
                _build_msg(
                    from_hdr="news@example.com",
                    subject="Weekly Digest: Security Alert",
                    date="Fri, 12 Jul 2026 08:00:00 +0000",
                ),
                (),
            ),
            # Read message excluded when unread_only=True
            "4": (
                _build_msg(
                    from_hdr="news@example.com",
                    subject="Weekly Digest: Read issue",
                    date="Sat, 13 Jul 2026 08:00:00 +0000",
                ),
                ("\\Seen",),
            ),
            # Outside before="2026-07-15" exclusive upper bound
            "5": (
                _build_msg(
                    from_hdr="news@example.com",
                    subject="Weekly Digest: Boundary day",
                    date="Wed, 15 Jul 2026 00:00:00 +0000",
                ),
                (),
            ),
        },
        "Folders/Newsletters": {},
    }
    fake = InMemoryIMAP(mailboxes)
    client = _client_for(settings, fake)

    plan_default = client.plan_bulk_move(
        source_folder="Folders/Triage",
        target_folder="Folders/Newsletters",
        from_addresses=["news@example.com"],
        subject_contains_any=["weekly digest"],
        subject_excludes_any=["security alert"],
        since="2026-07-10",
        before="2026-07-15",
        include_starred=False,
        unread_only=True,
    )
    assert plan_default["total_matches"] == 1
    assert plan_default["planned_count"] == 1
    assert plan_default["starred_skipped"] == 1
    assert [s["uid"] for s in plan_default["samples"]] == ["1"]
    assert all(readonly is True for _folder, readonly in fake.select_calls)

    # With include_starred=True, UID 2 is included as well.
    plan_with_starred = client.plan_bulk_move(
        source_folder="Folders/Triage",
        target_folder="Folders/Newsletters",
        from_addresses=["news@example.com"],
        subject_contains_any=["weekly digest"],
        subject_excludes_any=["security alert"],
        since="2026-07-10",
        before="2026-07-15",
        include_starred=True,
        unread_only=True,
    )
    assert plan_with_starred["planned_count"] == 2
    assert plan_with_starred["starred_skipped"] == 0
    assert [s["uid"] for s in plan_with_starred["samples"]] == ["1", "2"]


def test_plan_bulk_move_caps_at_oldest_1000_and_spreads_25_samples_evenly(settings):
    inbox: dict[str, tuple[bytes, tuple[str, ...]]] = {}
    base_raw = (
        b"From: bulk@example.com\r\n"
        b"To: user@example.com\r\n"
        b"Subject: Notice\r\n"
        b"Date: Wed, 01 Jan 2026 00:00:00 +0000\r\n\r\n"
        b"hi\r\n"
    )
    # 1,120 messages with same Date ordered ascending by UID 1..1120 (oldest 1,000 are 1..1000).
    for uid_num in range(1, 1_121):
        inbox[str(uid_num)] = (base_raw, ())

    fake = InMemoryIMAP({"INBOX": inbox, "Trash": {}})
    client = _client_for(settings, fake)
    plan = client.plan_bulk_move(
        target_folder="Trash",
        from_addresses=["bulk@example.com"],
    )
    assert plan["total_matches"] == 1_120
    assert plan["planned_count"] == 1_000
    assert plan["remaining_count"] == 120
    assert plan["sample_count"] == 25
    sample_uids = [int(item["uid"]) for item in plan["samples"]]
    assert sample_uids[0] == 1
    assert sample_uids[-1] == 1_000
    assert len(set(sample_uids)) == 25
    assert sample_uids == sorted(sample_uids)


def test_arrivals_after_plan_and_newly_starred_or_deleted_messages_are_protected(settings):
    fake = InMemoryIMAP(
        {
            "INBOX": {
                "1": (
                    _build_msg(
                        from_hdr="promo@example.com",
                        subject="Promo 1",
                        message_id="<p1@example.com>",
                    ),
                    (),
                ),
                "2": (
                    _build_msg(
                        from_hdr="promo@example.com",
                        subject="Promo 2 becomes starred",
                        message_id="<p2@example.com>",
                    ),
                    (),
                ),
                "3": (
                    _build_msg(
                        from_hdr="promo@example.com",
                        subject="Promo 3 disappears",
                        message_id="<p3@example.com>",
                    ),
                    (),
                ),
            },
            "Archive": {},
        }
    )
    client = _client_for(settings, fake)
    plan = client.plan_bulk_move(
        target_folder="Archive",
        from_addresses=["promo@example.com"],
    )
    assert plan["planned_count"] == 3

    # Between plan and execute:
    # - UID 4 arrives from the exact same sender promo@example.com (must NOT be moved!)
    # - UID 2 gets starred by the user (must be skipped!)
    # - UID 3 is deleted/moved elsewhere (must be skipped!)
    fake.mailboxes["INBOX"]["4"] = (
        _build_msg(
            from_hdr="promo@example.com",
            subject="New arrival after plan",
            message_id="<p4@example.com>",
        ),
        (),
    )
    raw2, _flags2 = fake.mailboxes["INBOX"]["2"]
    fake.mailboxes["INBOX"]["2"] = (raw2, ("\\Flagged",))
    del fake.mailboxes["INBOX"]["3"]

    outcome = client.execute_bulk_move(plan_id=plan["plan_id"], expected_count=3)
    assert outcome["completed"] is True
    assert outcome["moved"] == 1
    assert outcome["skipped"] == 2
    assert outcome["skipped_starred"] == 1
    assert outcome["skipped_missing"] == 1
    assert outcome["not_attempted"] == 0

    # UID 2 (newly starred) and UID 4 (arrived after plan) remain untouched in INBOX, still unread!
    assert set(fake.mailboxes["INBOX"]) == {"2", "4"}
    assert "\\seen" not in fake.mailboxes["INBOX"]["4"][1]
    assert len(fake.mailboxes["Archive"]) == 1


def test_expired_reused_unknown_wrong_count_and_uidvalidity_changed_plans_are_refused(settings):
    now = [1_000.0]
    store = BulkMovePlanStore(clock=lambda: now[0])
    fake = InMemoryIMAP(
        {
            "INBOX": {
                "1": (
                    _build_msg(
                        from_hdr="alerts@example.com",
                        subject="Alert 1",
                        message_id="<a1@example.com>",
                    ),
                    (),
                ),
                "2": (
                    _build_msg(
                        from_hdr="alerts@example.com",
                        subject="Alert 2",
                        message_id="<a2@example.com>",
                    ),
                    (),
                ),
            },
            "Archive": {},
        }
    )
    fake.uidvalidity["INBOX"] = 42
    client = _client_for(settings, fake, plan_store=store)

    # 1. Unknown plan_id refused
    with pytest.raises(BridgeError) as exc_unknown:
        client.execute_bulk_move(plan_id="plan_" + ("f" * 32), expected_count=1)
    assert exc_unknown.value.code == "PLAN_UNKNOWN"

    # 2. Wrong expected_count refused
    plan_a = client.plan_bulk_move(target_folder="Archive", from_addresses=["alerts@example.com"])
    with pytest.raises(BridgeError) as exc_count:
        client.execute_bulk_move(plan_id=plan_a["plan_id"], expected_count=1)
    assert exc_count.value.code == "PLAN_COUNT_MISMATCH"

    # 3. Expired plan (> 15 minutes) refused
    now[0] += 901.0
    with pytest.raises(BridgeError) as exc_expired:
        client.execute_bulk_move(plan_id=plan_a["plan_id"], expected_count=2)
    assert exc_expired.value.code == "PLAN_EXPIRED"

    # 4. UIDVALIDITY change refused without moving any message
    plan_b = client.plan_bulk_move(target_folder="Archive", from_addresses=["alerts@example.com"])
    fake.uidvalidity["INBOX"] = 43
    with pytest.raises(BridgeError) as exc_uv:
        client.execute_bulk_move(plan_id=plan_b["plan_id"], expected_count=2)
    assert exc_uv.value.code == "UIDVALIDITY_CHANGED"
    assert set(fake.mailboxes["INBOX"]) == {"1", "2"}

    # 5. Reused plan refused (both after UIDVALIDITY rejection and after normal execution)
    with pytest.raises(BridgeError) as exc_reused_b:
        client.execute_bulk_move(plan_id=plan_b["plan_id"], expected_count=2)
    assert exc_reused_b.value.code == "PLAN_ALREADY_USED"

    plan_c = client.plan_bulk_move(target_folder="Archive", from_addresses=["alerts@example.com"])
    ok = client.execute_bulk_move(plan_id=plan_c["plan_id"], expected_count=2)
    assert ok["moved"] == 2
    with pytest.raises(BridgeError) as exc_reused_c:
        client.execute_bulk_move(plan_id=plan_c["plan_id"], expected_count=2)
    assert exc_reused_c.value.code == "PLAN_ALREADY_USED"


def test_failed_batch_stops_without_retry_reports_accurate_counts_and_redacts_undo_log(settings):
    inbox: dict[str, tuple[bytes, tuple[str, ...]]] = {}
    for idx in range(1, 251):
        inbox[str(idx)] = (
            _build_msg(
                from_hdr="batch@example.com",
                subject=f"SENSITIVE_SUBJECT_{idx}",
                message_id=f"<batch-{idx}@example.com>",
            ),
            (),
        )
    fake = InMemoryIMAP({"INBOX": inbox, "Archive": {}})
    # Fail on the 2nd UID MOVE batch (UIDs 101..200); batch 3 (201..250) must not be attempted.
    fake.fail_move_on_call = 2
    client = _client_for(settings, fake)

    plan = client.plan_bulk_move(target_folder="Archive", from_addresses=["batch@example.com"])
    assert plan["planned_count"] == 250

    result = client.execute_bulk_move(plan_id=plan["plan_id"], expected_count=250)
    assert result["completed"] is False
    assert result["moved"] == 100
    assert result["skipped"] == 0
    assert result["failed_batch_count"] == 100
    assert result["not_attempted"] == 50
    # 2 UID MOVE commands sent (batch 1 succeeded, batch 2 failed, 0 retries, batch 3 skipped).
    assert len(fake.move_calls) == 2
    assert len(fake.mailboxes["Archive"]) == 100
    assert len(fake.mailboxes["INBOX"]) == 150

    # Undo log has 0600 mode and stores batch_id, folders, timestamp, and message_ids only.
    undo_path = settings.bulk_undo_log_path
    assert undo_path.is_file()
    if services().name == "posix":
        assert stat.S_IMODE(undo_path.stat().st_mode) == 0o600
    raw_undo = undo_path.read_text(encoding="utf-8")
    assert "SENSITIVE_SUBJECT_" not in raw_undo
    assert "Body for" not in raw_undo
    assert "batch@example.com" not in raw_undo
    entry = json.loads(raw_undo.strip().splitlines()[-1])
    assert set(entry) == {"batch_id", "source_folder", "target_folder", "timestamp", "message_ids"}
    assert len(entry["message_ids"]) == 100


def test_undo_bulk_move_restores_batch_and_reports_missing_not_found_and_ambiguous_ids(settings):
    fake = InMemoryIMAP(
        {
            "INBOX": {
                "1": (
                    _build_msg(
                        from_hdr="clean@example.com",
                        subject="Restore 1",
                        message_id="<restore-1@example.com>",
                    ),
                    (),
                ),
                "2": (
                    _build_msg(
                        from_hdr="clean@example.com",
                        subject="Restore 2 (will vanish from Archive)",
                        message_id="<vanish-2@example.com>",
                    ),
                    (),
                ),
                "3": (
                    _build_msg(
                        from_hdr="clean@example.com",
                        subject="No Message-ID header",
                        message_id=None,
                    ),
                    (),
                ),
                "4": (
                    _build_msg(
                        from_hdr="clean@example.com",
                        subject="Duplicate ID",
                        message_id="<dup-4@example.com>",
                    ),
                    (),
                ),
            },
            "Archive": {
                # Pre-existing message in Archive with same Message-ID <dup-4@example.com>
                "90": (
                    _build_msg(
                        from_hdr="clean@example.com",
                        subject="Existing copy in Archive",
                        message_id="<dup-4@example.com>",
                    ),
                    (),
                ),
                # Substring trap: <restore-1@example.com.other> cannot match <restore-1@example.com>
                "91": (
                    _build_msg(
                        from_hdr="other@example.com",
                        subject="Substring trap",
                        message_id="<restore-1@example.com.other>",
                    ),
                    (),
                ),
            },
        }
    )
    client = _client_for(settings, fake)
    plan = client.plan_bulk_move(target_folder="Archive", from_addresses=["clean@example.com"])
    exec_res = client.execute_bulk_move(plan_id=plan["plan_id"], expected_count=4)
    assert exec_res["moved"] == 4

    # Remove <vanish-2@example.com> from Archive before undo to simulate user emptying it.
    for uid_key, (raw_bytes, _fl) in list(fake.mailboxes["Archive"].items()):
        if b"<vanish-2@example.com>" in raw_bytes:
            del fake.mailboxes["Archive"][uid_key]

    undo_res = client.undo_bulk_move(exec_res["batch_id"])
    assert undo_res["completed"] is True
    assert undo_res["restored"] == 1
    assert undo_res["not_found_message_ids"] == ["<vanish-2@example.com>"]
    assert undo_res["skipped_missing_message_id"] == 1
    assert undo_res["skipped_ambiguous_message_ids"] == ["<dup-4@example.com>"]

    # <restore-1@example.com> is back in INBOX and still unread (\Seen never set).
    assert len(fake.mailboxes["INBOX"]) == 1
    restored_raw, restored_flags = next(iter(fake.mailboxes["INBOX"].values()))
    assert b"<restore-1@example.com>" in restored_raw
    assert "\\seen" not in restored_flags


def test_bulk_move_refuses_when_imap_move_capability_is_absent(settings):
    fake = InMemoryIMAP(
        {
            "INBOX": {
                "1": (
                    _build_msg(
                        from_hdr="a@example.com", subject="Hi", message_id="<1@example.com>"
                    ),
                    (),
                )
            },
            "Archive": {},
        },
        capabilities=(b"IMAP4rev1",),
    )
    with pytest.raises(BridgeError) as exc_info:
        _client_for(settings, fake).plan_bulk_move(
            target_folder="Archive",
            from_addresses=["a@example.com"],
        )
    assert exc_info.value.code == "MOVE_UNSUPPORTED"


def test_get_unsubscribe_info_parses_rfc8058_wraps_untrusted_urls_and_opens_no_network(
    settings, monkeypatch
):
    def _forbid_network(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("get_unsubscribe_info opened a network connection")

    monkeypatch.setattr(socket, "create_connection", _forbid_network)
    monkeypatch.setattr(urllib.request, "urlopen", _forbid_network)

    fake = InMemoryIMAP(
        {
            "INBOX": {
                "10": (
                    _build_msg(
                        from_hdr="Newsletter <news@example.com>",
                        subject="Monthly update",
                        list_unsubscribe=(
                            "<mailto:unsub@example.com?subject=unsubscribe>, "
                            "<https://example.com/unsub?id=123>, "
                            "<javascript:alert(1)>"
                        ),
                        list_unsubscribe_post="List-Unsubscribe=One-Click",
                        auth_results="mail.proton.ch; spf=pass; dkim=pass; dmarc=pass",
                    ),
                    (),
                ),
                # HTTP-only List-Unsubscribe cannot satisfy RFC 8058 One-Click (requires HTTPS)
                "11": (
                    _build_msg(
                        from_hdr="Legacy <legacy@example.com>",
                        subject="HTTP only",
                        list_unsubscribe="<http://legacy.example.com/unsub>",
                        list_unsubscribe_post="List-Unsubscribe=One-Click",
                        auth_results="mail.proton.ch; spf=fail; dkim=none; dmarc=fail",
                    ),
                    (),
                ),
            }
        }
    )

    @contextmanager
    def _conn(_self: ProtonBridgeClient, **_kw: Any) -> Any:
        yield fake

    monkeypatch.setattr("proton_safe_mcp.mail.ProtonBridgeClient.connection", _conn)
    srv = create_server(settings, read_only=True)

    async def _query() -> tuple[dict[str, Any], dict[str, Any]]:
        with monkeypatch.context() as loop_mp:
            loop_mp.setattr(socket.socket, "connect", _forbid_network)
            async with Client(srv) as client:
                r10 = await client.call_tool("get_unsubscribe_info", {"uid": "10"})
                assert not r10.is_error
                r11 = await client.call_tool("get_unsubscribe_info", {"uid": "11"})
                assert not r11.is_error
                return r10.structured_content, r11.structured_content

    info10, info11 = asyncio.run(_query())

    assert info10["has_list_unsubscribe"] is True
    assert info10["one_click_supported"] is True
    assert info10["url_counts"] == {"https": 1, "http": 0, "mailto": 1, "ignored_schemes": 1}
    assert info10["authentication"] == {"spf": "pass", "dkim": "pass", "dmarc": "pass"}
    assert 'kind="UNSUBSCRIBE_INFO"' in info10["untrusted_content"]
    assert "HTTPS-Unsubscribe-URL: https://example.com/unsub?id=123" in info10["untrusted_content"]
    assert (
        "Mailto-Unsubscribe-URI: mailto:unsub@example.com?subject=unsubscribe"
        in info10["untrusted_content"]
    )
    assert "javascript:" not in info10["untrusted_content"]

    assert info11["has_list_unsubscribe"] is True
    assert info11["list_unsubscribe_post_one_click"] is True
    assert info11["one_click_supported"] is False
    assert info11["authentication"] == {"spf": "fail", "dkim": "none", "dmarc": "fail"}
    assert all(readonly is True for _folder, readonly in fake.select_calls)
