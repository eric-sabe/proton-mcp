# Divergences from upstream `fbossiere/proton-safe-mcp` `v2.4.2`

This repository (`eric-sabe/proton-mcp`) forks [`fbossiere/proton-safe-mcp`](https://github.com/fbossiere/proton-safe-mcp) at release `v2.4.2` (commit `d6e5b0021925c34871728908c4d4274238dda401`, 2026-12-15), created by Francois Bossiere under the MIT License. Upstream release notes through `v2.4.2` remain verbatim in [`CHANGELOG.md`](CHANGELOG.md), and the Phase 1 security review that guided these modifications lives in [`AUDIT.md`](AUDIT.md). Every architectural, dependency, tool-surface, and CI change relative to `d6e5b00` is catalogued below.

## Pruned subsystems and dependencies

Upstream bundled a PySide6 desktop setup wizard, OS installer pipelines, and OpenAI Codex onboarding plugins alongside the core STDIO MCP server. The fork removes every non-server layer to keep the auditable codebase focused on loopback IMAP:

- Deleted the Qt desktop assistant (`src/proton_safe_mcp/desktop/`), client onboarding and runtime probes (`src/proton_safe_mcp/onboarding/`), Codex plugin manifests and skills (`plugins/`, `.agents/`), and their GUI and packaging test modules.
- Deleted the Ubuntu `.deb` / PyInstaller scripts and Windows Inno Setup build pipeline (`packaging/`), MkDocs documentation site (`docs/`, `mkdocs.yml`), MCP directory manifests (`glama.json`, `server.json`, `llms-install.md`), devcontainer definitions (`.devcontainer/`), GitHub issue and PR templates, and documentation/release workflows (`.github/workflows/docs.yml`, `.github/workflows/release.yml`).
- Removed local-disk outgoing attachment staging (`src/proton_safe_mcp/attachments.py` and `tests/test_attachments.py`) so no MCP tool stages arbitrary uploaded blobs on disk.
- Trimmed `pyproject.toml` and regenerated `uv.lock`: removed the `desktop`, `docs`, and `packaging` optional extras, dropped six unused direct dependency pins left over from FastMCP 3.x (`authlib`, `certifi`, `dnspython`, `joserfc`, `msgpack`, `opentelemetry-api`), and replaced upstream `fastmcp==4.2.9` (77 locked runtime packages and a default PyPI startup update check) with the official `mcp==2.3.0` Python SDK (`mcp.server.mcpserver.MCPServer`, 44 locked runtime packages, zero update checks or startup network traffic).

## Loopback lockdown, official MCP SDK migration, and Bridge TLS pinning

Upstream hard-coded `"127.0.0.1"` in `Settings.from_env()` and `Settings.from_stored()` while leaving `bridge_host` as a mutable `Settings` field, ignored `PROTON_BRIDGE_HOST` when set, left FastMCP's default startup PyPI update check active, and connected to Bridge STARTTLS with `ssl.CERT_NONE`. The fork closes all four gaps:

- `BRIDGE_HOST` in `src/proton_safe_mcp/config.py` is now an immutable `Final[str] = "127.0.0.1"` constant. `bridge_host` was removed from `Settings` constructor fields (exposed only as a read-only property returning `BRIDGE_HOST`), and setting `PROTON_BRIDGE_HOST` in `os.environ` now aborts startup with `ConfigurationError` (`HOST_OVERRIDE_FORBIDDEN`).
- `src/proton_safe_mcp/server.py` replaces `fastmcp.FastMCP` with `mcp.server.mcpserver.MCPServer` from the official `mcp==2.3.0` SDK, removing FastMCP's PyPI update-check code from the dependency closure and keeping process network traffic limited to `127.0.0.1` IMAP.
- Added `src/proton_safe_mcp/tls_pin.py` (`tests/test_tls_pin.py`) to enforce trust-on-first-use certificate pinning for Proton Mail Bridge. `proton-safe-mcp setup` connects to `127.0.0.1` STARTTLS without sending `LOGIN`, writes Bridge's DER certificate atomically as `0600` PEM (`bridge_cert.pem`) inside the `0700` state directory, and prints its uppercase colon-separated SHA-256 fingerprint. Runtime IMAP sessions require `TLSv1.2+` (`ssl.CERT_REQUIRED`) and verify the peer's binary DER SHA-256 digest with `hmac.compare_digest` before sending `LOGIN`, failing closed (`BRIDGE_TLS_MISMATCH`) on certificate rotation until `proton-safe-mcp setup --rotate-cert --cert-only` is run.
- Extended `proton-safe-mcp setup` with `--rotate-cert`, `--cert-only`, and `--password-only` flags, and added a `tls_certificate` (`CERT_PINNED`) health check to `proton-safe-mcp doctor`.

## OS Keychain policy and macOS support

Upstream supported Linux Secret Service and Windows Credential Manager, rejected `Darwin` in `doctor`, and permitted a `PROTON_BRIDGE_PASSWORD` environment fallback when running without `--config`. The fork enforces OS Keychain storage across all three desktop platforms:

- Added first-class macOS support (`Darwin`) across `src/proton_safe_mcp/secrets.py`, `src/proton_safe_mcp/platform_services/posix.py`, and `src/proton_safe_mcp/doctor.py`, approving `keyring.backends.macOS` on macOS alongside `keyring.backends.Windows` on Windows and `keyring.backends.SecretService` (`secretstorage >= 3.2`) on Linux.
- Removed the `PROTON_BRIDGE_PASSWORD` fallback in `secrets.py` and `config.py`. If `PROTON_BRIDGE_PASSWORD` or `PROTON_BRIDGE_PASS` is present in `os.environ`, startup fails immediately with `ENV_SECRET_FORBIDDEN` without reading or printing the variable's contents.
- Required an approved OS keyring backend in every configuration mode, rejecting plaintext, file-backed (`keyrings.alt`), fail, or null backends whether `--config` is used or not.

## MCP tool surface and `--read-only` registration

Upstream registered 14 MCP tools (eight read tools, four outgoing attachment-staging tools, and two draft tools). The fork replaces that surface with 18 audited IMAP, bulk-move, and PDF-quarantine tools on `MCPServer` (eight read tools and ten write tools) and adds registration-time read-only isolation (`serve --read-only`, `PROTON_MCP_READ_ONLY`, and `[bridge].read_only` in `config.toml`), omitting all ten write and quarantine-export tools from `MCPServer` registration when enabled.

| Upstream `v2.4.2` tool | Hardened fork tool | Change summary |
| --- | --- | --- |
| `list_folders` | `list_folders` | Retained; sanitizes returned folder names with `strip_untrusted_text`. |
| `list_messages`, `search_messages` | `search_messages` | Unified folder browsing and search with validated `query`, `from_address`, `to_address`, `subject`, `since`, `before`, `unread_only`, `starred_only`, `folder`, and `limit` filters, sorting newest first by parsed `Date` header (`INTERNALDATE`, then `UID` fallback) before applying `limit`. |
| `read_message` | `get_message` | Renamed; enforces pre-fetch `RFC822.SIZE` ceiling, parses `Authentication-Results` (`spf`, `dkim`, `dmarc`), adds inline `[TRUNCATED: ...]` markers, and wraps output in 128-bit nonce tags. |
| (none) | `get_thread` | Added; reconstructs threads chronologically across the target folder, `INBOX`, and `Sent` via `Message-ID`, `In-Reply-To`, and `References` using `BODY.PEEK` under message and character caps. |
| (inline metadata in `read_message`) | `list_attachments` | Added; returns sanitized attachment metadata via `BODY.PEEK` without raw bytes. |
| `extract_attachment_text` | `get_attachment_text` | Renamed; keeps size-capped in-memory PDF/TXT/CSV extraction and adds invisible-Unicode stripping, page/char truncation markers, and 128-bit nonce wrapping. |
| (none) | `save_attachment` | Added; exports one verified PDF attachment (byte-zero `%PDF-` magic and `PdfReader` trailer validation under the byte cap) as `0600` `<stem>-<sha256[:12]>.pdf` inside the fixed `0700` quarantine folder (`<state_dir>/quarantine` or startup `PROTON_MCP_QUARANTINE_DIR`), returning `saved_path` and `sha256`. |
| (none) | `save_message_pdf` | Added; renders one sanitized email envelope and HTML-stripped plain-text body into an inert multi-page PDF 1.4 receipt (`src/proton_safe_mcp/pdf_render.py`, zero remote fetches, zero scripts or actions) inside the fixed `0700` quarantine folder, returning `saved_path`, `page_count`, and `sha256`. |
| `mailbox_status`, `list_sender_addresses`, `get_reply_context` | (removed) | Dropped standalone status, alias-inspection, and pre-quoted reply tools (`doctor` handles health checks; `get_message` and `get_thread` supply message headers). |
| `begin_attachment_upload`, `upload_attachment_chunk`, `finish_attachment_upload`, `discard_attachment` | (removed) | Removed local-disk outgoing attachment staging tools. |
| `create_confirmed_draft` | `create_draft` | Renamed; drops outgoing `attachment_tokens` while keeping sender allowlist validation, CRLF rejection, escaped HTML alternatives, and `allow_unthreaded_reply` checks. |
| `update_draft` | `update_draft` | Retained; preserves existing attachments on native Proton drafts when revising headers or body text and moves the superseded draft to `Trash` via `UID MOVE`. |
| (none) | `delete_draft` | Added; verifies an exact unique `Message-ID` inside `Drafts` and moves it to `Trash` via `UID MOVE` (never `EXPUNGE`). |
| (none) | `move_message` | Added; moves one UID between validated folders via `UID MOVE` without any `COPY` plus `\Deleted` plus `EXPUNGE` fallback. |
| (none) | `plan_bulk_move` | Added; previews sender-filtered (`addr` or `@domain`) bulk moves via `BODY.PEEK`, capping at the oldest 1,000 matches, returning 25 evenly spaced samples, and issuing a 15-minute single-use in-memory `plan_id` bound to exact UIDs and `UIDVALIDITY`. |
| (none) | `execute_bulk_move` | Added; executes a single-use `plan_id` after verifying `expected_count` and `UIDVALIDITY` via `UID MOVE` batches of 100 and appends `Message-ID`-only records to `0600` `bulk_moves.jsonl`. |
| (none) | `undo_bulk_move` | Added; restores a recorded `batch_id` from `target_folder` back to `source_folder` by exact unique `Message-ID` via `UID MOVE` batches of 100. |
| (none) | `get_unsubscribe_info` | Added; parses RFC 2369 `List-Unsubscribe`, RFC 8058 `List-Unsubscribe-Post` one-click headers, and `Authentication-Results` via `BODY.PEEK` with all URLs nonce-wrapped as untrusted data. |
| (none) | `set_flags` | Added; mutates only `\Seen` and `\Flagged` via `UID STORE` (never `\Deleted`). |
| (none) | `apply_label` | Added; copies one UID into an existing Proton `Labels/...` folder via `UID COPY`. |

## Prompt-injection hygiene and local audit log

Upstream converted HTML bodies to plain text and bounded `read_message` output length, while returning decoded headers and bodies as plain JSON strings without invisible-Unicode stripping, inline truncation text, untrusted-data delimiters, or a tool-invocation audit log. The fork adds two dedicated security modules:

- `src/proton_safe_mcp/sanitize.py` (`tests/test_sanitize.py`): `strip_untrusted_text` removes ASCII control bytes, zero-width marks, bidirectional overrides and isolates, Unicode line/paragraph separators, and Unicode Tags (`U+E0000` through `U+E007F`). `html_to_plain_text` drops `<script>`, `<style>`, `<head>`, `<title>`, `<noscript>`, `<template>`, `<svg>`, `<object>`, `<embed>`, and `<iframe>` subtrees alongside elements hidden via `hidden`, `aria-hidden="true"`, or inline CSS (`display:none`, `visibility:hidden`, `opacity:0`, `font-size:0`), accurately tracking void HTML tags so nesting depth cannot desynchronize. `truncate_text` appends explicit `[TRUNCATED: ...]` markers, and `wrap_untrusted_content` encloses every untrusted mail or attachment payload in `<UNTRUSTED_THIRD_PARTY_DATA>` tags keyed with a fresh 128-bit cryptographic nonce and HTML-escaped metadata attributes.
- `src/proton_safe_mcp/audit.py` (`tests/test_audit.py`): `AuditLogger` appends one compact JSON record per MCP tool call to `0600` `audit.jsonl` inside the private state directory (`O_APPEND | O_NOFOLLOW` on POSIX, protected owner-only DACL and reparse-point refusal on Windows). Records store UTC ISO-8601 `timestamp`, `tool`, `status` (`ok` or `error`), optional `error_code`, and `arguments` with `body_text` and secret/token fields redacted to character lengths.

## CI, secret scanning, and documentation

- Updated `.github/workflows/ci.yml` to remove the deleted Ubuntu `.deb` and Windows Inno Setup build jobs, keep all GitHub Actions pinned to full 40-character commit SHAs, add `macos-latest` alongside `ubuntu-latest` (Python 3.11 through 3.14) and `windows-latest` in the pytest matrix, enforce `slop-lint` across Markdown deliverables and Python comments, and scan full git history with SHA-256-verified `gitleaks` `v8.30.1`.
- Rewrote `README.md` and `SECURITY.md` for pinned-commit macOS, Windows, and Linux deployments with Claude Desktop and Claude Code, and added `AUDIT.md` and `CHANGES.md`.
