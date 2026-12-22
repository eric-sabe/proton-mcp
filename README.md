# Proton Safe MCP

`proton-safe-mcp` is a hardened local [Model Context Protocol](https://modelcontextprotocol.io) server built on the official `mcp==2.3.0` Python SDK (`mcp.server.mcpserver.MCPServer`) that connects MCP clients over STDIO to [Proton Mail Bridge](https://proton.me/mail/bridge) on `127.0.0.1`. This repository (`eric-sabe/proton-mcp`) forks [`fbossiere/proton-safe-mcp`](https://github.com/fbossiere/proton-safe-mcp) (`v2.4.2`) by Francois Bossiere under the MIT License, strips the desktop GUI and installer layers, adds macOS Keychain support and `0600` Bridge TLS certificate pinning, enforces prompt-injection sanitization with 128-bit nonce delimiters, and narrows the server to 18 audited IMAP, bulk-move, and PDF-quarantine tools.

The server contains no SMTP client and no send tool. Drafts saved through MCP stay in Proton Mail until you inspect the recipients and body and press Send yourself. Starting the server with `serve --read-only` omits every write tool at registration time so an unattended triage session can only read and search mail.

## Host requirements

The primary target host is macOS running the official Proton Mail Bridge application signed into a paid Proton account, with Python 3.11 through 3.14 and [`uv`](https://docs.astral.sh/uv/) installed. The server stores and reads the Bridge-generated IMAP password exclusively through the native OS credential store and refuses to start if only a plaintext or null keyring backend is available.

| Platform | Required credential store | Local state directory and file isolation |
| --- | --- | --- |
| macOS (primary) | macOS Keychain (`keyring.backends.macOS`) | `~/.local/state/proton-safe-mcp` (`0700` directory, `0600` files, UID check, `O_NOFOLLOW`) |
| Windows 11 x64 | Windows Credential Manager (`keyring.backends.Windows`, local-machine persistence) | `%LOCALAPPDATA%\Proton Safe\state` (protected owner-only DACL, reparse points refused) |
| Linux | Freedesktop Secret Service (`keyring.backends.SecretService`, `secretstorage >= 3.2`) | `~/.local/state/proton-safe-mcp` (`0700` directory, `0600` files, UID check, `O_NOFOLLOW`) |

## Install from a pinned commit

Clone this repository locally, check out a specific commit SHA that you have reviewed, and install the locked runtime wheel graph with `uv`:

```bash
git clone https://github.com/eric-sabe/proton-mcp.git
cd proton-mcp
git checkout <pinned-commit-sha>
uv sync --frozen --no-dev
```

Never run ephemeral package runners such as `npx` or `uvx`, and never use floating `pip install` commands against a personal mailbox. Ephemeral or unpinned package runners pull mutable upstream releases and execute unreviewed code in a process that holds your Bridge credential and reads decrypted mail. `uv sync --frozen --no-dev` verifies every wheel against the SHA-256 digests committed in `uv.lock` and installs only the five direct runtime packages (`mcp==2.3.0`, `filelock`, `keyring`, `pydantic`, and `pypdf`) and their 44-package locked runtime closure into `.venv`.

## Initial setup and health check

Before starting the MCP server, make sure Proton Mail Bridge is running locally and note the Bridge-generated IMAP password and local IMAP port (`1143` by default) shown inside the Bridge window. Never enter your primary Proton account password; Bridge issues a separate local IMAP credential that works only on `127.0.0.1`.

Run `setup` once from the repository checkout to pin Bridge's local STARTTLS certificate and store the Bridge IMAP password in macOS Keychain:

```bash
PROTON_BRIDGE_USER="you@proton.me" \
PROTON_IMAP_PORT="1143" \
.venv/bin/proton-safe-mcp setup
```

During `setup`, the CLI connects to `127.0.0.1:1143`, negotiates IMAP `STARTTLS` without sending `LOGIN`, captures Bridge's self-signed X.509 certificate on first use, writes it atomically to `bridge_cert.pem` with `0600` permissions inside the `0700` state directory, and prints its uppercase SHA-256 fingerprint for verification. It then prompts twice on the terminal via `getpass` (keeping the secret out of shell history and the process argument table) and saves the credential in macOS Keychain under the `proton-safe-mcp` service entry.

Run `doctor` to verify the installation before wiring an MCP client:

```bash
PROTON_BRIDGE_USER="you@proton.me" \
PROTON_IMAP_PORT="1143" \
.venv/bin/proton-safe-mcp doctor
```

`doctor` checks platform support, configuration validity, `0700` state directory permissions, the `0600` pinned `bridge_cert.pem` file, OS Keychain availability and stored credential presence, and an authenticated loopback Bridge `STARTTLS` plus `NOOP` round-trip verified against the pinned certificate. Neither `doctor` nor `doctor --json` prints stored secrets or mailbox data, and JSON reports omit filesystem paths.

## Configure Claude Desktop and Claude Code

Point your MCP client directly at `/absolute/path/to/proton-mcp/.venv/bin/proton-safe-mcp`. Start with `["serve", "--read-only"]` to verify folder listing and search with all write tools unregistered, then change `"args"` to `["serve"]` when you want draft creation and message organization tools enabled.

For Claude Desktop on macOS, edit `~/Library/Application Support/Claude/claude_desktop_config.json`. The read-only configuration registers only the six read tools:

```json
{
  "mcpServers": {
    "proton-safe": {
      "command": "/absolute/path/to/proton-mcp/.venv/bin/proton-safe-mcp",
      "args": ["serve", "--read-only"],
      "env": {
        "PROTON_BRIDGE_USER": "you@proton.me",
        "PROTON_IMAP_PORT": "1143"
      }
    }
  }
}
```

To enable draft creation, draft updates, folder moves, flag updates, and Proton label copies in Claude Desktop, remove `"--read-only"` from `"args"` and optionally declare additional allowed sender aliases from the same Bridge account in `PROTON_BRIDGE_ALIASES`:

```json
{
  "mcpServers": {
    "proton-safe": {
      "command": "/absolute/path/to/proton-mcp/.venv/bin/proton-safe-mcp",
      "args": ["serve"],
      "env": {
        "PROTON_BRIDGE_USER": "you@proton.me",
        "PROTON_IMAP_PORT": "1143",
        "PROTON_BRIDGE_ALIASES": "alias@proton.me"
      }
    }
  }
}
```

For Claude Code, register the server with `claude mcp add-json` using `--read-only` first:

```bash
claude mcp add-json proton-safe '{
  "type": "stdio",
  "command": "/absolute/path/to/proton-mcp/.venv/bin/proton-safe-mcp",
  "args": ["serve", "--read-only"],
  "env": {
    "PROTON_BRIDGE_USER": "you@proton.me",
    "PROTON_IMAP_PORT": "1143"
  }
}'
```

To switch Claude Code to draft-enabled mode later, remove the entry with `claude mcp remove proton-safe` and re-run `claude mcp add-json` with `"args": ["serve"]`.

Do not set `PROTON_BRIDGE_HOST` in the client environment block or your shell, and never pass Bridge passwords in `PROTON_BRIDGE_PASSWORD` or `PROTON_BRIDGE_PASS`. If `PROTON_BRIDGE_HOST` is present in the environment (even when set to `127.0.0.1` or an empty string), startup aborts immediately with `HOST_OVERRIDE_FORBIDDEN`. If `PROTON_BRIDGE_PASSWORD` or `PROTON_BRIDGE_PASS` is present in the environment, startup aborts immediately with `ENV_SECRET_FORBIDDEN` without reading or echoing its value.

## Configuration reference

The server reads configuration either from environment variables (default) or exclusively from a private `0600` TOML file when you pass `--config /absolute/path/to/config.toml` to the CLI. The two sources never mix.

| Environment variable | Default | Purpose |
| --- | --- | --- |
| `PROTON_BRIDGE_USER` | required | Primary Proton address configured in Bridge (`you@proton.me`) |
| `PROTON_IMAP_PORT` | `1143` | Local Bridge IMAP port (`1` to `65535`) |
| `PROTON_BRIDGE_ALIASES` | empty | Optional comma-separated additional `From` addresses (up to 24) |
| `PROTON_MCP_READ_ONLY` | `false` | Register only the 8 read tools when set to `true`, `1`, or `yes` |
| `PROTON_MCP_STATE_DIR` | platform state path | Optional absolute path override for `bridge_cert.pem`, `audit.jsonl`, and `bulk_moves.jsonl` |
| `PROTON_MCP_QUARANTINE_DIR` | `<state_dir>/quarantine` | Optional startup-only absolute `0700` directory for `save_attachment` and `save_message_pdf` PDF exports |
| `PROTON_MCP_MAX_RECEIVED_ATTACHMENT_BYTES` | `10485760` | Received attachment extraction and PDF export ceiling in bytes (10 MiB default, 25 MiB max) |
| `PROTON_MCP_MAX_BODY_CHARS` | `100000` | Outgoing draft body character limit (500,000 max) |

## MCP tool surface

The server exposes 18 MCP tools across read, preview/unsubscribe inspection, PDF-quarantine export, and mailbox-write operations. When `--read-only` (or `PROTON_MCP_READ_ONLY=true`) is active, `MCPServer` registers only the first eight tools below, so all ten host-write and mailbox-write tools are absent from `tools/list` and cannot be invoked.

| Tool | Registered in `--read-only` | Behavior |
| --- | --- | --- |
| `list_folders` | Yes | Lists IMAP folders and Proton `Labels/...` mailboxes via `LIST` with control and invisible characters stripped. |
| `search_messages` | Yes | Searches one folder via `BODY.PEEK` using validated text, sender, recipient, subject, date (`YYYY-MM-DD`), unread, and starred filters, sorting newest first by parsed `Date` header (falling back to `INTERNALDATE`, then `UID`) before applying `limit`. |
| `get_message` | Yes | Fetches one message by digits-only `uid` via `BODY.PEEK` after verifying `RFC822.SIZE`, strips HTML and hidden elements to plain text, parses `Authentication-Results`, and wraps content in nonce tags. |
| `get_thread` | Yes | Reconstructs a conversation chronologically across the target folder, `INBOX`, and `Sent` by `Message-ID`, `In-Reply-To`, and `References` via `BODY.PEEK` under per-message and total character caps. |
| `list_attachments` | Yes | Returns attachment index, sanitized filename, MIME type, byte size, `text_extractable`, and `pdf_exportable` metadata via `BODY.PEEK` without exposing raw bytes. |
| `get_attachment_text` | Yes | Extracts bounded text in memory from received PDF (up to 50 pages, unencrypted), TXT, or CSV attachments under the byte cap and wraps sanitized output in nonce tags. |
| `plan_bulk_move` | Yes | Narrows candidates via IMAP `SEARCH` and verifies exact address or `@domain` sender filters, subject filters, `Date` bounds, and flags locally via `BODY.PEEK`, planning up to the oldest 1,000 matches, returning up to 25 evenly spaced samples, and issuing a 15-minute single-use in-memory `plan_id` bound to exact UIDs and `UIDVALIDITY`. |
| `get_unsubscribe_info` | Yes | Parses `List-Unsubscribe`, `List-Unsubscribe-Post` (RFC 8058 one-click support), and `Authentication-Results` (`spf`, `dkim`, `dmarc`) via `BODY.PEEK`, wrapping URLs as untrusted data without opening URLs or sending mail. |
| `save_attachment` | No | Verifies byte-zero `%PDF-` header and PDF trailer structure under the byte cap and writes one received PDF attachment as `0600` `<stem>-<sha256[:12]>.pdf` inside the fixed `0700` quarantine folder, returning `saved_path` and `sha256`. |
| `save_message_pdf` | No | Renders one received email (sanitized headers and HTML-stripped plain-text body, zero remote fetches, zero scripts or actions) into a `0600` multi-page PDF receipt inside the fixed `0700` quarantine folder, returning `saved_path`, `page_count`, and `sha256`. |
| `create_draft` | No | Validates sender allowlist and up to 25 bare recipient addresses against CRLF injection, generates an escaped HTML alternative, and appends an unsent `\Draft` message to `Drafts`. |
| `update_draft` | No | Matches an existing draft in `Drafts` by `Message-ID`, preserves existing attachments on native Proton drafts, saves and verifies the replacement in `Drafts`, and moves the superseded draft to `Trash`. |
| `delete_draft` | No | Verifies an exact `Message-ID` match inside `Drafts` (refusing non-draft folders) and moves that draft to `Trash` via `UID MOVE`. |
| `move_message` | No | Moves one message UID between existing folders via `UID MOVE`, refusing any fallback to `COPY` plus `EXPUNGE`. |
| `execute_bulk_move` | No | Consumes a single-use `plan_id` after verifying `expected_count` and `UIDVALIDITY`, moves only planned UIDs in `UID MOVE` batches of 100 (skipping vanished or newly starred messages and stopping without retry on batch failure), and writes `0600` `bulk_moves.jsonl` with `Message-ID`s only. |
| `undo_bulk_move` | No | Reads `bulk_moves.jsonl` by `batch_id`, locates unique exact `Message-ID` matches in the target folder, and moves them back to the source folder via `UID MOVE` in batches of 100. |
| `set_flags` | No | Updates only `\Seen` (`read`) and `\Flagged` (`starred`) flags via `UID STORE`; `\Deleted` cannot be set. |
| `apply_label` | No | Applies an existing Proton label by copying the message UID into `Labels/<name>` via `UID COPY` while leaving the source message in place. |

Draft-enabled mode still imports no `smtplib` module and contains zero SMTP send paths, zero `EXPUNGE` calls, and zero `\Deleted` flag writes. Deleting a draft with `delete_draft` or moving a message to `Trash` with `move_message` uses IMAP `UID MOVE` so messages remain recoverable in Proton Mail Trash. Reply drafts require `allow_unthreaded_reply=true` after user confirmation because Proton Mail Bridge does not preserve conversation threading on IMAP-appended drafts.

## Threat model

Connecting an LLM agent to a personal mailbox places untrusted external input next to authenticated mailbox operations. The controls below narrow what network peers and untrusted mail payloads can reach.

### Protected assets

The server protects four assets: the local Bridge IMAP credential stored in the OS Keychain, the decrypted mail and attachment corpus accessible through Bridge, mailbox integrity (preventing silent outbound sends or irreversible `EXPUNGE` deletions), and the host filesystem (no tool accepts a caller-supplied file path; PDF exports write exclusively as `0600` files inside the fixed `0700` quarantine directory and never open or execute files). The server never requests or holds your primary Proton account password, two-factor secret, recovery phrase, or OpenPGP private key.

### Trust boundaries

Four distinct boundaries govern execution:

1. Loopback Bridge transport (`127.0.0.1`): `BRIDGE_HOST` is an immutable `"127.0.0.1"` constant in code, and `PROTON_BRIDGE_HOST` is rejected at startup. Every IMAP session negotiates `STARTTLS` (`TLSv1.2` minimum, `ssl.CERT_REQUIRED`) and performs a constant-time SHA-256 comparison of the peer's binary DER certificate against `0600` `bridge_cert.pem` before `LOGIN` is sent. The server runs on the official `mcp==2.3.0` Python SDK (`MCPServer`), which contains zero PyPI update checks, startup banners, or telemetry endpoints, so the server process makes zero non-loopback network connections.
2. OS Keychain boundary: credentials live only in macOS Keychain, Windows Credential Manager, or Linux Secret Service. Environment password variables are refused at startup, interactive `setup` reads passwords via `getpass`, and IMAP authentication errors raise a fixed `BRIDGE_AUTH_FAILED` code without interpolating secrets or raw server banners.
3. Private local state (`0700` / `0600`): `bridge_cert.pem` and `audit.jsonl` (plus any optional `config.toml`) are opened with `O_NOFOLLOW` on POSIX and with reparse-point refusal plus protected owner-only DACLs on Windows, rejecting symlinks and foreign UID ownership as well as group or world permissions.
4. STDIO client and cloud model boundary: the server opens no listening socket and speaks MCP over STDIO to the parent client process. Any message text or attachment excerpt returned by a read tool leaves the Bridge boundary and is sent by your MCP client to its configured LLM provider.

### Prompt-injection hygiene and audit logging

Every email subject, sender header, folder listing, attachment filename, message body, and extracted attachment text is treated as attacker-controlled input:

- HTML sanitization (`html_to_plain_text`): HTML messages are converted to plain text with stdlib `HTMLParser` without fetching remote images or external links. The parser drops `<script>`, `<style>`, `<head>`, `<title>`, `<noscript>`, `<template>`, `<svg>`, `<object>`, `<embed>`, and `<iframe>` subtrees, and suppresses elements hidden via `hidden`, `aria-hidden="true"`, or inline styles (`display:none`, `visibility:hidden`, `opacity:0`, `font-size:0`) so hidden prompt text is stripped before reaching the model.
- Invisible Unicode stripping (`strip_untrusted_text`): all untrusted strings strip ASCII control characters, zero-width and directional marks (`U+200B` through `U+200F`, `U+FEFF`, `U+00AD`, `U+180E`, `U+2060` through `U+2064`), bidirectional overrides and isolates (`U+202A` through `U+202E`, `U+2066` through `U+2069`), Unicode line and paragraph separators (`U+2028`, `U+2029`), and the Unicode Tags block (`U+E0000` through `U+E007F`) used for invisible ASCII smuggling.
- Nonce-delimited data blocks (`wrap_untrusted_content`): untrusted mail output is wrapped inside `<UNTRUSTED_THIRD_PARTY_DATA kind="..." nonce="...">` and a matching closing tag using a fresh 128-bit cryptographic hex nonce per call. Metadata attributes escape `&`, `<`, `>`, `"`, and `'` and collapse line breaks so a crafted header or filename cannot break out of the opening delimiter tag.
- Explicit truncation and fetch bounds: before fetching a full RFC 822 message via `BODY.PEEK[]`, the client checks `RFC822.SIZE` against the raw fetch ceiling so oversized messages cannot exhaust memory. Truncated message bodies, thread views, search match lists, and PDF page extractions include inline `[TRUNCATED: ...]` markers alongside structured boolean flags.
- Bounded attachment inspection and PDF quarantine export: `list_attachments` returns metadata only. `get_attachment_text` parses only unencrypted PDF (capped at 50 pages), TXT, and CSV attachments in memory within `PROTON_MCP_MAX_RECEIVED_ATTACHMENT_BYTES` (10 MiB default, 25 MiB hard cap). When write tools are enabled, `save_attachment` exports verified PDF attachments (requiring byte-zero `%PDF-` magic and valid PDF trailer structure) and `save_message_pdf` renders sanitized email receipts via a pure-Python PDF 1.4 generator with zero external fetches, writing `0600` `<stem>-<sha256[:12]>.pdf` files inside the fixed `0700` quarantine directory without executing or opening them.
- Registration-time `--read-only` mode: starting with `serve --read-only` omits all ten host-write and mailbox-write tools from the `MCPServer` instance.
- Redacted append-only audit log: every tool invocation appends one JSON line (`O_APPEND | O_NOFOLLOW`, mode `0600`) to `audit.jsonl` inside the private state directory, recording the UTC ISO-8601 timestamp, tool name, outcome (`ok` or `error_code`), and call arguments with `body_text` and secret-bearing fields redacted to character counts (`{"redacted": true, "chars": N}`).

### Out-of-scope threats

This server does not defend against four classes of threat:

1. Compromise of the local OS user account: malware running under your local UID can talk directly to `127.0.0.1` Bridge or trigger OS Keychain reads permitted to your session. Keep full-disk encryption (FileVault, BitLocker, or LUKS) enabled and run only trusted code under your desktop account.
2. A trojanized Proton Mail Bridge binary or compromised MCP client binary: the server trusts the Bridge certificate pinned during `setup` and returns requested mail text to the parent STDIO client.
3. Confidentiality against your configured LLM provider: any mail or attachment text read by an MCP tool is transmitted by the MCP client to the model endpoint processing the conversation.
4. Persuasive visible prompt injection within enabled tools: sanitization and nonce tags block hidden-HTML and invisible-Unicode smuggling, but no text filter stops a model from obeying visible adversarial instructions inside an email body. Use `--read-only` for unattended inbox triage, and do not pair mail-reading tools with shell, filesystem, or outbound network write tools in unattended sessions. Before sending any draft in Proton Mail, check every recipient address alongside the subject and body.

## Rotate Bridge password and TLS certificate

When you reset or regenerate the Bridge IMAP password inside Proton Mail Bridge, update the OS Keychain credential without replacing the pinned TLS certificate:

```bash
PROTON_BRIDGE_USER="you@proton.me" \
PROTON_IMAP_PORT="1143" \
.venv/bin/proton-safe-mcp setup --password-only
```

When reinstalling Proton Mail Bridge or regenerating its local TLS certificate causes connections to fail closed with `BRIDGE_TLS_MISMATCH`, verify that you intentionally triggered the Bridge change on your machine, then rotate the pinned `0600` certificate without re-entering the Keychain password:

```bash
PROTON_BRIDGE_USER="you@proton.me" \
PROTON_IMAP_PORT="1143" \
.venv/bin/proton-safe-mcp setup --rotate-cert --cert-only
```

Running `setup` without `--rotate-cert` refuses to overwrite an existing `bridge_cert.pem` (`CERT_ALREADY_PINNED`) so silent certificate changes cannot be accepted accidentally. Run `.venv/bin/proton-safe-mcp doctor` after either rotation to confirm `CERT_PINNED` and Bridge authentication pass.

## Development and verification

Install development dependencies from the frozen lockfile and run the full local verification suite. All tests run in memory against fake IMAP servers and ephemeral `127.0.0.1:0` loopback sockets without connecting to a live Proton Mail Bridge or touching real OS Keychain entries:

```bash
uv sync --frozen --extra dev
uv run pytest --cov --cov-report=term-missing
uv run ruff check .
uv run ruff format --check .
uv run mypy
uv run pip-audit
npx --yes slop-lint@0.10.3 --fail-on-warn README.md AUDIT.md CHANGES.md SECURITY.md
npx --yes slop-lint@0.10.3 --fail-on-warn --code --no-rates src tests
```

## Upstream attribution and license

This repository is a hardened fork of [`fbossiere/proton-safe-mcp`](https://github.com/fbossiere/proton-safe-mcp) (`v2.4.2`, commit `d6e5b0021925c34871728908c4d4274238dda401`), originally created by Francois Bossiere. See [`CHANGES.md`](CHANGES.md) for a complete record of divergences from upstream `v2.4.2` and [`AUDIT.md`](AUDIT.md) for the Phase 1 security audit.

Licensed under the [MIT License](LICENSE). Copyright (c) 2026 Francois Bossiere; fork modifications Copyright (c) 2026 Eric Sabe. This project is not affiliated with or endorsed by Proton AG. "Proton Mail" and "Proton Mail Bridge" are trademarks of Proton AG.
