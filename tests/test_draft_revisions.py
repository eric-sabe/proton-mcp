from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from pathlib import Path
from typing import Any

import pytest

from proton_safe_mcp.draft_revisions import DraftChanges, revise_draft
from proton_safe_mcp.errors import BridgeError, DraftError, ProtonMCPError
from proton_safe_mcp.mail import ProtonBridgeClient


class Mailbox:
    capabilities = (b"IMAP4rev1", b"MOVE")

    def __init__(self) -> None:
        self.drafts: dict[str, bytes] = {}
        self.trash: dict[str, bytes] = {}
        self.next_uid = 1
        self.fail_append = self.fail_move = self.lose_response = False

    def append(
        self, folder: str, flags: str, date: object, payload: bytes
    ) -> tuple[str, list[bytes]]:
        assert (folder, flags, date) == ("Drafts", "(\\Draft)", None)
        if self.fail_append:
            return "NO", []
        uid = str(self.next_uid)
        self.next_uid += 1
        self.drafts[uid] = payload
        if self.lose_response:
            raise BridgeError("Connection lost")
        return "OK", [f"[APPENDUID 1 {uid}]".encode()]

    def select(self, folder: str, *, readonly: bool) -> tuple[str, list[bytes]]:
        assert (folder, readonly) == ("Drafts", False)
        return "OK", [str(len(self.drafts)).encode()]

    def uid(self, command: str, *args: str) -> tuple[str, list[Any]]:
        if command == "SEARCH":
            header, field, quoted = args
            assert (header, field) == ("HEADER", "Message-ID")
            ids = [
                uid
                for uid, raw in self.drafts.items()
                if quoted[1:-1]
                in str(BytesParser(policy=policy.default).parsebytes(raw)["Message-ID"])
            ]
            return "OK", [" ".join(ids).encode()]
        uid, field = args
        if command == "MOVE":
            assert field == "Trash"
            if self.fail_move:
                return "NO", []
            self.trash[uid] = self.drafts.pop(uid)
            return "OK", [b"completed"]
        assert command == "FETCH" and field.startswith("(BODY.PEEK[")
        payload = self.drafts[uid]
        return "OK", [(b"1 FETCH", payload), b")"]


@pytest.fixture
def mailbox(settings):
    bridge = ProtonBridgeClient(settings)
    box = Mailbox()

    @contextmanager
    def connect():
        yield box

    bridge.connection = connect  # type: ignore[method-assign]
    return bridge, box


def create(bridge: ProtonBridgeClient, **kwargs: Any) -> dict[str, Any]:
    params: dict[str, Any] = {
        "from_address": bridge.settings.default_sender,
        "to": ("a@example.com",),
        "cc": ("c@example.com",),
        "bcc": ("b@example.com",),
        "subject": "Meeting",
        "body_text": "First paragraph.\n\nSecond paragraph.",
    }
    params.update(kwargs)
    return bridge.create_draft(**params)


def test_create_and_two_edits_preserve_recipients_and_retire_superseded_versions(mailbox):
    bridge, box = mailbox
    create(bridge)
    unrelated = box.drafts["1"]

    created = bridge.create_draft(
        from_address=bridge.settings.default_sender,
        to=("a@example.com",),
        cc=(),
        bcc=("b@example.com",),
        subject="Same subject",
        body_text="My first draft.",
    )
    assert created["sent"] is False
    assert created["body_text"] == "My first draft."

    first = revise_draft(
        bridge,
        created["message_id"],
        DraftChanges(body_text="Hello <team>!\n\nRegards,"),
    )
    result = revise_draft(
        bridge,
        first["message_id"],
        DraftChanges(subject="Updated"),
    )

    assert len(box.drafts) == 2 and box.drafts["1"] == unrelated
    assert len(box.trash) == 2
    assert result["to"] == ["a@example.com"] and result["bcc"] == ["b@example.com"]
    assert result["body_text"] == "Hello <team>!\n\nRegards,"
    message = BytesParser(policy=policy.default).parsebytes(box.drafts["4"])
    assert message["Subject"] == result["subject"] == "Updated"
    assert "".join(str(message["Message-ID"]).split()) == result["message_id"]
    html_part = message.get_body(("html",))
    assert html_part is not None
    assert "&lt;team&gt;" in html_part.get_content()


def test_native_draft_preserves_existing_attachments_on_body_and_header_revisions(mailbox):
    bridge, box = mailbox
    msg = EmailMessage()
    msg["Message-ID"] = "<old@example.com>"
    msg["From"] = f"Me <{bridge.settings.default_sender}>"
    msg["To"] = "a@example.com"
    msg.set_content("Original")
    msg.add_attachment(
        b"exact file",
        maintype="text",
        subtype="plain",
        filename="brief\u200b.txt",
    )
    box.append("Drafts", "(\\Draft)", None, msg.as_bytes())

    first = revise_draft(bridge, "<old@example.com>", DraftChanges(body_text="Revised body"))
    assert first["attachment_names"] == ["brief.txt"]
    retained = BytesParser(policy=policy.default).parsebytes(box.drafts["2"])
    assert next(retained.iter_attachments()).get_payload(decode=True) == b"exact file"

    second = revise_draft(bridge, first["message_id"], DraftChanges(cc=["c@example.com"]))
    assert second["attachment_names"] == ["brief.txt"]
    assert second["cc"] == ["c@example.com"]
    assert len(box.drafts) == 1
    assert len(box.trash) == 2


@pytest.mark.parametrize("failure", ["fail_append", "fail_move", "lose_response"])
def test_failed_revision_can_resume_without_an_extra_copy(mailbox, failure):
    bridge, box = mailbox
    original = create(bridge)
    old_id = original["message_id"]
    setattr(box, failure, True)
    with pytest.raises(BridgeError):
        revise_draft(bridge, old_id, DraftChanges(subject="Revised"))
    assert "1" in box.drafts
    setattr(box, failure, False)
    result = revise_draft(bridge, old_id, DraftChanges(subject="Revised"))
    assert result["updated"] is True and result["sent"] is False
    assert list(box.drafts) == ["2"] and list(box.trash) == ["1"]
    with pytest.raises(DraftError, match="no longer exists"):
        revise_draft(bridge, old_id, DraftChanges(subject="Another version"))
    assert list(box.drafts) == ["2"]


def test_ambiguous_or_missing_draft_creates_nothing(mailbox):
    bridge, box = mailbox
    old = create(bridge)
    box.drafts["2"] = box.drafts["1"]
    with pytest.raises(BridgeError, match="Ambiguous"):
        revise_draft(bridge, old["message_id"], DraftChanges(body_text="new"))
    with pytest.raises(DraftError, match="no longer exists"):
        revise_draft(bridge, "<missing@example.com>", DraftChanges(body_text="new"))
    assert box.next_uid == 2 and not box.trash


def test_concurrent_revisions_do_not_split_the_draft(mailbox):
    bridge, box = mailbox
    old = create(bridge)

    def revise(text: str) -> bool:
        try:
            return bool(
                revise_draft(bridge, old["message_id"], DraftChanges(subject=text))["updated"]
            )
        except DraftError as error:
            assert "no longer exists" in str(error)
            return False

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(revise, ["Version A", "Version B"])) == [False, True]
    assert len(box.drafts) == len(box.trash) == 1


def test_changed_draft_survives_interrupted_cleanup(mailbox):
    bridge, box = mailbox
    old = create(bridge)
    box.fail_move = True
    with pytest.raises(BridgeError, match="Revision saved"):
        revise_draft(bridge, old["message_id"], DraftChanges(subject="Revised"))
    box.fail_move = False
    box.drafts["1"] += b"edit from Proton"
    with pytest.raises(DraftError, match="changed during revision"):
        revise_draft(bridge, old["message_id"], DraftChanges(subject="Revised"))
    assert list(box.drafts) == ["1"] and list(box.trash) == ["2"]


@pytest.mark.parametrize(
    "changes",
    [
        DraftChanges(body_text=""),
        DraftChanges(subject="new\r\nBcc: other@example.com"),
        DraftChanges(from_address="other@example.com"),
        DraftChanges(to=[]),
        DraftChanges(),
    ],
)
def test_invalid_edits_leave_original_alone(mailbox, changes):
    bridge, box = mailbox
    original = create(bridge)
    with pytest.raises(ProtonMCPError):
        revise_draft(bridge, original["message_id"], changes)
    assert list(box.drafts) == ["1"] and not box.trash


def test_missing_move_capability_never_appends(mailbox):
    bridge, box = mailbox
    original = create(bridge)
    box.capabilities = (b"IMAP4rev1",)
    with pytest.raises(BridgeError, match="targeted MOVE"):
        revise_draft(bridge, original["message_id"], DraftChanges(body_text="Changed"))
    assert list(box.drafts) == ["1"] and not box.trash


def test_native_draft_cannot_carry_oversized_or_excess_attachments_forward(mailbox, monkeypatch):
    bridge, box = mailbox
    message = EmailMessage()
    message["Message-ID"] = "<large@example.com>"
    message["From"] = bridge.settings.default_sender
    message["To"] = "a@example.com"
    message.set_content("Body")
    message.add_attachment(b"too large", maintype="text", subtype="plain", filename="brief.txt")
    box.append("Drafts", "(\\Draft)", None, message.as_bytes())
    monkeypatch.setattr(bridge, "settings", replace(bridge.settings, max_attachment_bytes=4))
    with pytest.raises(DraftError, match="attachment size"):
        revise_draft(bridge, "<large@example.com>", DraftChanges(subject="New"))
    assert list(box.drafts) == ["1"] and not box.trash


def test_native_draft_with_more_than_ten_attachments_is_refused(mailbox):
    bridge, box = mailbox
    message = EmailMessage()
    message["Message-ID"] = "<many@example.com>"
    message["From"] = bridge.settings.default_sender
    message["To"] = "a@example.com"
    message.set_content("Body")
    for idx in range(11):
        message.add_attachment(b"x", maintype="text", subtype="plain", filename=f"f{idx}.txt")
    box.append("Drafts", "(\\Draft)", None, message.as_bytes())
    with pytest.raises(DraftError, match="at most 10 attachments"):
        revise_draft(bridge, "<many@example.com>", DraftChanges(subject="New"))
    assert list(box.drafts) == ["1"] and not box.trash


def test_native_incomplete_draft_can_be_edited_without_inventing_content(mailbox):
    bridge, box = mailbox
    message = EmailMessage()
    message["Message-ID"] = "<incomplete@example.com>"
    message["From"] = bridge.settings.default_sender
    message["To"] = ""
    message.set_content("")
    box.append("Drafts", "(\\Draft)", None, message.as_bytes())
    result = revise_draft(bridge, "<incomplete@example.com>", DraftChanges(subject="Notes"))
    assert result["to"] == [] and result["body_text"] == ""
    assert len(box.drafts) == 1


@pytest.mark.parametrize("refused", [False, True])
def test_local_cleanup_failure_preserves_mailbox_outcome(mailbox, monkeypatch, refused):
    bridge, box = mailbox
    original = create(bridge)
    unlink = Path.unlink

    def refuse_revision_cleanup(path: Path, **kwargs: Any) -> None:
        if path.name.startswith("revision-"):
            raise PermissionError
        unlink(path, **kwargs)

    monkeypatch.setattr(Path, "unlink", refuse_revision_cleanup)
    box.fail_append = refused
    if refused:
        with pytest.raises(BridgeError, match=r"Bridge refused.*record could not be removed"):
            revise_draft(bridge, original["message_id"], DraftChanges(subject="Revised"))
        assert list(box.drafts) == ["1"] and not box.trash
    else:
        saved = revise_draft(bridge, original["message_id"], DraftChanges(subject="Revised"))
        assert saved["updated"] and saved["cleanup_warnings"]
        assert list(box.drafts) == ["2"] and list(box.trash) == ["1"]
