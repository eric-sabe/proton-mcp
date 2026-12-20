"""Append-only local JSONL audit logger with secret and message-body redaction."""

from __future__ import annotations

import contextlib
import json
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final, Literal

from .platform_services import services

_REDACTED_EXACT_KEYS: Final[frozenset[str]] = frozenset(
    {
        "body_text",
        "body",
        "content",
        "password",
        "secret",
        "token",
        "data_base64",
    }
)
_REDACTED_SUFFIXES: Final[tuple[str, ...]] = (
    "_body",
    "_password",
    "_secret",
    "_token",
)


def _is_sensitive_key(key: str) -> bool:
    lowered = key.casefold()
    return lowered in _REDACTED_EXACT_KEYS or lowered.endswith(_REDACTED_SUFFIXES)


def _redacted_marker(value: Any) -> dict[str, Any] | None:
    if value is None:
        return None
    if isinstance(value, str):
        return {"redacted": True, "chars": len(value)}
    return {"redacted": True}


def _sanitize_value(value: Any) -> Any:
    if value is None or isinstance(value, bool | int | float | str):
        return value
    if isinstance(value, Mapping):
        return redact_arguments(value)
    if isinstance(value, list | tuple):
        return [_sanitize_value(item) for item in value]
    return str(value)


def redact_arguments(arguments: Mapping[str, Any]) -> dict[str, Any]:
    """Return a JSON-serializable copy of tool arguments with sensitive payloads redacted."""
    redacted: dict[str, Any] = {}
    for raw_key, value in arguments.items():
        key = str(raw_key)
        if _is_sensitive_key(key):
            redacted[key] = _redacted_marker(value)
        else:
            redacted[key] = _sanitize_value(value)
    return redacted


class AuditLogger:
    """Append redacted MCP tool invocation records to a private 0600 JSONL file."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)

    def record(
        self,
        *,
        tool: str,
        arguments: Mapping[str, Any],
        status: Literal["ok", "error"],
        error_code: str | None = None,
    ) -> None:
        """Append one compact JSON audit record to ``self.path``."""
        entry: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "tool": tool,
            "arguments": redact_arguments(arguments),
            "status": status,
        }
        if error_code is not None:
            entry["error_code"] = error_code

        line = (json.dumps(entry, separators=(",", ":")) + "\n").encode("utf-8")
        platform = services()
        platform.ensure_private_directory(self.path.parent)
        if not self.path.exists() and not self.path.is_symlink():
            with contextlib.suppress(FileExistsError):
                platform.create_private_file(self.path)
        platform.append_to_private_file(self.path, line)
