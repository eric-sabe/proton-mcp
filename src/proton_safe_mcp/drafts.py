"""Draft content validation performed before any IMAP write."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from .addresses import validate_address
from .config import Settings
from .errors import DraftError
from .message_ids import validate_message_id

MAX_FOLDER_CHARS = 255


def resolve_sender(settings: Settings, value: str | None) -> str:
    """Return the configured From address a draft may use, defaulting to the primary one."""
    if value is None or not value.strip():
        return settings.default_sender
    address = validate_address(value)
    for configured in settings.sender_addresses:
        if configured.casefold() == address.casefold():
            # Return the configured spelling so the header never echoes client casing.
            return configured
    raise DraftError(
        f"{address!r} is not a configured sender address. Configured senders: "
        f"{', '.join(settings.sender_addresses)}."
    )


def resolve_reply_target(
    *,
    reply_to_uid: str | None,
    reply_to_folder: str | None,
    reply_to_message_id: str | None,
) -> tuple[str | None, str | None, str | None]:
    """Validate the reply-threading inputs and return them resolved.

    ``reply_to_uid`` and ``reply_to_message_id`` are both present or both absent, because a
    UID identifies which message to thread onto and the Message-ID binds that UID to the
    specific message read earlier. ``reply_to_folder`` is optional alongside them, defaulting
    to INBOX, and is rejected on its own.

    Threading is all that replying adds. The parent message contributes no recipient, no
    subject, and no body here: those stay explicit inputs.
    """
    if reply_to_uid is None and reply_to_message_id is None:
        if reply_to_folder is not None:
            raise DraftError(
                "reply_to_folder is only meaningful with reply_to_uid and reply_to_message_id"
            )
        return None, None, None
    if reply_to_uid is None or reply_to_message_id is None:
        raise DraftError("Replying in a thread requires both reply_to_uid and reply_to_message_id")
    if not reply_to_uid.isdigit():
        raise DraftError("reply_to_uid must contain digits only")
    folder = "INBOX" if reply_to_folder is None else reply_to_folder
    if not folder or "\r" in folder or "\n" in folder or len(folder) > MAX_FOLDER_CHARS:
        raise DraftError("reply_to_folder contains a line break or is too long")
    return reply_to_uid, folder, validate_message_id(reply_to_message_id)


@dataclass(frozen=True, slots=True)
class DraftContent:
    from_address: str
    to: tuple[str, ...]
    cc: tuple[str, ...]
    bcc: tuple[str, ...]
    subject: str
    body_text: str
    reply_to_uid: str | None = None
    reply_to_folder: str | None = None
    reply_to_message_id: str | None = None


def validate_draft(
    settings: Settings,
    *,
    from_address: str | None,
    to: Sequence[str],
    cc: Sequence[str] = (),
    bcc: Sequence[str] = (),
    subject: str,
    body_text: str,
    reply_to_uid: str | None = None,
    reply_to_folder: str | None = None,
    reply_to_message_id: str | None = None,
    preserve_empty_to: bool = False,
    preserve_empty_body: bool = False,
) -> DraftContent:
    """Validate and freeze the exact content of a draft before any IMAP write."""
    sender = resolve_sender(settings, from_address)
    reply_uid, reply_folder, reply_message_id = resolve_reply_target(
        reply_to_uid=reply_to_uid,
        reply_to_folder=reply_to_folder,
        reply_to_message_id=reply_to_message_id,
    )
    recipients = tuple(validate_address(item) for item in to)
    cc_values = tuple(validate_address(item) for item in cc)
    bcc_values = tuple(validate_address(item) for item in bcc)
    if not recipients and not preserve_empty_to:
        raise DraftError("At least one To recipient is required")
    if len(recipients) + len(cc_values) + len(bcc_values) > 25:
        raise DraftError("A draft may contain at most 25 recipients")
    if "\r" in subject or "\n" in subject or len(subject) > 998:
        raise DraftError("Subject contains a line break or is too long")
    if (not body_text and not preserve_empty_body) or len(body_text) > settings.max_body_chars:
        raise DraftError(f"body_text must contain 1 to {settings.max_body_chars} characters")
    return DraftContent(
        from_address=sender,
        to=recipients,
        cc=cc_values,
        bcc=bcc_values,
        subject=subject,
        body_text=body_text,
        reply_to_uid=reply_uid,
        reply_to_folder=reply_folder,
        reply_to_message_id=reply_message_id,
    )
