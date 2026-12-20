# Phase 1 security audit of Proton Mail Bridge MCP servers

Connecting an LLM client to a personal mailbox exposes two assets at once: the credential that authenticates to Proton Mail Bridge, and the decrypted mail corpus where any external sender can plant prompt-injection payloads. This report audits `fbossiere/proton-safe-mcp` (commit `d6e5b0021925c34871728908c4d4274238dda401`, tag `v2.4.2`, 2026-12-15) and `miketigerblue/proton-bridge-mcp` (commit `ac07191715865dff92a9e9e30b78027397206715`, post-`v0.3.0` `main`, 2026-12-05). Both repositories were cloned into `./vendor-audit/` with git hooks disabled and read line by line; no code or install script was executed. Because both candidates are active, MIT-licensed loopback Bridge servers and the first candidate provides a sound foundation, `chandshy/mailpouch` was not cloned.

We recommend forking `fbossiere/proton-safe-mcp` at `v2.4.2` and stripping its desktop installer and Codex onboarding layers. Its core IMAP engine (`src/proton_safe_mcp/mail.py`, `drafts.py`, `draft_revisions.py`, `received_attachments.py`, `secrets.py`, `server.py`) already enforces a hard-coded `127.0.0.1` target, `BODY.PEEK` reads, HTML-to-text conversion, bounded attachment text extraction, strict CRLF and UID validation, OS keyring storage, `setup` and `doctor` CLI commands, zero SMTP code, zero `EXPUNGE` calls, and a fake-IMAP test suite. By contrast, `miketigerblue/proton-bridge-mcp` permits host overrides through `PROTON_BRIDGE_HOST`, lacks HTML-to-text stripping, writes raw attachment bytes to arbitrary host paths, permanently expunges messages, combines email composition and SMTP delivery in one tool call, passes the Bridge password on a subprocess command line, and accepts unvalidated UID ranges and CRLF characters in IMAP arguments.

## Candidate 1 (`fbossiere/proton-safe-mcp`)

The `proton-safe-mcp` repository contains 157 files, including 39 Python modules under `src/` and 26 test files totaling 9,566 lines. Roughly three quarters of `src/` and `packaging/` implement an optional PySide6 setup wizard for Ubuntu and Windows (`src/proton_safe_mcp/desktop/`, `onboarding/`, `packaging/`) alongside bundled OpenAI Codex plugin manifests (`plugins/proton-safe/`). The stdio MCP server and IMAP client occupy 3,736 lines across 16 top-level modules in `src/proton_safe_mcp/`.

### Tool surface

The server registers 14 MCP tools in `src/proton_safe_mcp/server.py`, split into eight read tools, four local attachment-staging tools, and two IMAP draft tools. No tool sends mail or triggers outbound network traffic beyond loopback IMAP.

| Tool | Classification | Behavior |
| --- | --- | --- |
| `mailbox_status` | read | Connects to Bridge IMAP and reads `INBOX` message and unseen counts via `STATUS`. |
| `list_folders` | read | Lists IMAP mailboxes and Proton label folders via `LIST`. |
| `list_sender_addresses` | read | Reads startup settings in memory and returns the configured primary sender and aliases. |
| `list_messages` | read | Opens one folder read-only and fetches up to 100 message header summaries via `BODY.PEEK`. |
| `search_messages` | read | Opens one folder read-only and runs an escaped `UID SEARCH TEXT` query (up to 100 summaries). |
| `read_message` | read | Fetches one message via `BODY.PEEK[]`, strips HTML to text, caps length, and lists attachment metadata. |
| `extract_attachment_text` | read | Fetches one message via `BODY.PEEK[]` and extracts bounded text from a PDF, TXT, or CSV attachment in memory. |
| `get_reply_context` | read | Fetches one message via `BODY.PEEK[]` and suggests a `Re:` subject, candidate addresses, and a `> ` quote. |
| `begin_attachment_upload` | write | Creates an upload metadata file and empty `.part` file in the local private state directory. |
| `upload_attachment_chunk` | write | Decodes one ordered base64 chunk and appends bytes to the staged `.part` file. |
| `finish_attachment_upload` | write | Verifies byte count and SHA-256 digest, renames `.part` to `.blob`, and issues a single-use token. |
| `discard_attachment` | write, destructive | Deletes one staged outgoing upload file and token from local disk; touches no mailbox state. |
| `create_confirmed_draft` | write | Appends a validated plain-text and escaped-HTML draft to `Drafts` with `(\Draft)` and consumes attachment tokens. |
| `update_draft` | write, destructive | Appends a revised draft to `Drafts`, verifies storage, and moves the superseded draft to `Trash` via `UID MOVE`. |

### Network calls and TLS handling

The MCP runtime contains one network call site: `ProtonBridgeClient.connection()` in `src/proton_safe_mcp/mail.py` (lines 207 to 214) opens `imaplib.IMAP4(self.settings.bridge_host, self.settings.imap_port, timeout=30)` and immediately negotiates `client.starttls(ssl_context=context)`. Both `Settings.from_env()` (`config.py`, line 119) and `Settings.from_stored()` (`config.py`, line 158) hard-code `bridge_host="127.0.0.1"`. `PROTON_BRIDGE_HOST` is ignored, and the closed TOML parser (`configuration_store.py`, line 113) rejects any `[bridge]` key outside the three documented account settings (`user`, `imap_port`, `aliases`). One minor internal gap remains: `Settings.bridge_host` is still a dataclass field instead of a constant, so internal Python callers can pass a different string in code. The IMAP port defaults to `1143` and is configurable via `PROTON_IMAP_PORT` or `[bridge].imap_port` (`1` to `65535`).

Two TLS and non-runtime findings require attention during hardening:

1. Unverified Bridge TLS (`mail.py`, lines 208 to 212): the client sets `context.check_hostname = False` and `context.verify_mode = ssl.CERT_NONE`. It never pins or verifies Bridge's self-signed TLS certificate, which fails the Phase 2 certificate-pinning requirement.
2. Non-server endpoints in optional modules: the Qt desktop assistant (`desktop/single_instance.py`, lines 48 to 105) opens a per-user local Unix socket or Windows named pipe via `QLocalServer` for single-window detection and opens fixed `https://` documentation URLs in the OS browser when a user clicks help buttons (`desktop/app.py`, lines 903 to 907). A separate Windows build script (`packaging/windows/fetch_innosetup.py`, lines 59 to 71) downloads Inno Setup from `https://github.com/jrsoftware/issrc/releases/download/...` with SHA-256 and Authenticode checks during installer builds. Deleting those optional directories removes every non-IMAP endpoint.

### Credential handling

The CLI command `proton-safe-mcp setup` (`cli.py`, lines 35 to 46) reads the Bridge password from the terminal with `getpass.getpass()` and stores it in the OS credential store through `keyring.set_password("proton-safe-mcp", user, password)` (`secrets.py`, lines 65 to 69). In `mail.py` (lines 224 to 235), `client.login()` catches `imaplib.IMAP4.error` and raises a fixed `BridgeError("Proton Bridge login failed", code="BRIDGE_AUTH_FAILED")` message without interpolating the password or raw server reply. Neither `doctor` (`doctor.py`, lines 179 to 220) nor the assistant journal (`onboarding/journal.py`, lines 22 and 98 to 110, which blocks secret-bearing key names) writes credentials to disk or stdout, and no tool output exposes them.

Two credential findings fail Phase 2 requirements as written:

1. Environment variable fallback (`secrets.py`, lines 98 to 113; `config.py`, lines 99 to 105): when the server runs without `--config`, `get_bridge_password()` checks `os.environ.get("PROTON_BRIDGE_PASSWORD")` before querying `keyring`. Phase 2 forbids accepting the password from environment blocks under all modes.
2. Missing macOS Keychain support (`doctor.py`, lines 70 to 79; `platform_services/posix.py`, lines 55 to 57; `secrets.py`, lines 123 to 136): `_platform_check()` only accepts `Linux` and `Windows`, causing `proton-safe-mcp doctor` to fail with `PLATFORM_UNSUPPORTED` on macOS (`Darwin`). In addition, `PosixServices.approved_keyring_modules` only approves `keyring.backends.SecretService` and imports `secretstorage`, so managed keyring validation rejects `keyring.backends.macOS` on macOS.

### Dependencies

The repository includes a complete `uv.lock` lockfile with SHA-256 hashes for every wheel and source distribution. `pyproject.toml` declares 10 direct runtime dependencies, which resolve to 38 runtime packages in `uv.lock` (10 direct and 28 transitive; 135 packages across all optional extras). Every one of the 38 runtime packages ships prebuilt wheels in `uv.lock`, so frozen wheel installation runs zero `setup.py` or PEP 517 build hooks. Four transitive packages ship native binary wheels (`cffi`, `cryptography`, `msgpack`, `pydantic-core`), and all packages are maintained (`pip-audit` runs in CI).

Six of the 10 direct dependencies (`authlib`, `certifi`, `dnspython`, `joserfc`, `msgpack`, `opentelemetry-api`) are unused direct pins left over from `fastmcp` 3.x security floor bumps in `v2.3.2` and `v2.3.3`. In addition, `fastmcp==4.2.9` is a wrapper around `fastmcp-slim[client,server]==4.2.9` that pulls in `uvicorn`, `starlette`, `websockets`, `watchfiles`, `httpx2`, `cyclopts`, `pyperclip`, and `py-key-value-aio`. Switching to `fastmcp-slim[mcp]==4.2.9` alongside `filelock`, `keyring`, `pydantic`, and `pypdf` sheds 15 unused server-extra packages.

### Outbound traffic and telemetry

No telemetry or update-check calls appear in `proton_safe_mcp`'s own Python modules, and `opentelemetry-api` carries no configured exporter. However, `fastmcp==4.2.9` defaults `fastmcp.settings.check_for_updates` to `"stable"`, `fastmcp.settings.show_server_banner` to `True`, and `fastmcp.settings.telemetry_mode` to `"native"`. Because `server.py` calls `mcp.run()` with default banner settings, `fastmcp.utilities.version_check` issues an outbound HTTPS `GET` via `httpx2` to `https://pypi.org/pypi/fastmcp/json` on startup unless `check_for_updates="off"` and `show_server_banner=False` are set explicitly. Hardening must disable both settings and set `telemetry_mode="off"` so outbound traffic from the server process is strictly limited to `127.0.0.1` on the configured Bridge IMAP port.

### Email content handling

`read_message` (`mail.py`, lines 327 to 352 and 688 to 720) caps returned body text at `max_chars` (default `20,000`, configurable per call from `500` to `100,000`) and sets `"truncated": True` when the extracted body exceeds `max_chars`. `list_messages` and `search_messages` cap results at `limit` (default `20`, maximum `100`). For HTML handling, `_body_as_text()` prefers `text/plain` parts when present and falls back to `_HTMLTextExtractor` (stdlib `HTMLParser`), which drops `<script>`, `<style>`, `<head>`, and `<title>` subtrees and strips all markup to text. The parser never fetches remote images or external stylesheets, and never follows links. `read_message` returns attachment metadata only (`attachment_index`, `filename`, `content_type`, `size_bytes`, `text_extractable`). `extract_attachment_text` (`received_attachments.py`, lines 23 to 96) enforces a raw byte ceiling (`10 MiB` default, `25 MiB` maximum) before extracting text in memory from PDF (`pypdf`, capped at 50 pages, rejecting encrypted PDFs) as well as plain-text (`text/plain`, `text/csv`) attachments; it strips ASCII control characters and never writes or executes files.

Four prompt-injection hygiene gaps remain relative to Phase 2:

1. No untrusted-data delimiter block: message-reading and attachment-extraction tools return raw strings in JSON fields next to a static `"security_notice"` key, while `list_messages` and `search_messages` return decoded headers (`Subject`, `From`, `To`) with no untrusted wrapper.
2. No invisible-Unicode stripping: `_body_as_text()` removes NUL bytes (`\x00`), and `received_attachments.py` strips ASCII control bytes, but zero-width joiners and bidirectional override characters remain intact in headers and message bodies.
3. Missing truncation markers: `read_message` and `extract_attachment_text` return a boolean `"truncated"` field with no explicit inline truncation marker in the text, and `search_messages` drops matches past `limit` without reporting total match count or truncation status.
4. Unbounded IMAP `BODY.PEEK[]` fetch on `read_message` (`mail.py`, line 643): fetching a message with a 25 MiB attachment pulls the entire RFC 822 payload into memory and base64-decodes every attachment in `_attachment_metadata()` just to compute `len(payload)`.

### Maintenance signals

The repository has 74 commits between 2026-08-29 and 2026-12-15 across 19 tagged releases (`v1.0.0` to `v2.4.2`), licensed under MIT (`Copyright (c) 2026 Francois Bossiere`). Its 9,566-line pytest suite exercises the IMAP client, draft revision state machine, keyring policies, CLI, and tool schemas against fake IMAP servers with zero live mailbox connections. GitHub Actions CI (`.github/workflows/ci.yml`) pins every third-party action to a commit SHA and runs `ruff`, `mypy --strict`, `pytest --cov` on Python 3.11 through 3.14 (Ubuntu) and Python 3.12 (Windows), and `pip-audit`. CI lacks a secret-scanning job.

## Candidate 2 (`miketigerblue/proton-bridge-mcp`)

The `proton-bridge-mcp` repository contains 26 files (5,090 lines across 25 text files plus one PNG icon). The entire MCP server lives in a single 1,407-line module (`proton_bridge_mcp.py`), accompanied by a 346-line interactive macOS installer (`bootstrap.py`), two shell scripts (`install.sh`, `setup_keychain.sh`), hash-pinned `requirements.txt` and `requirements-dev.txt` lockfiles, and one 690-line helper test file (`tests/test_helpers.py`).

### Tool surface

The server registers 10 MCP tools in `proton_bridge_mcp.py`. Although `proton_read_email` carries `readOnlyHint: True`, passing `mark_seen=True` opens the mailbox read-write and mutates the `\Seen` flag.

| Tool | Classification | Behavior |
| --- | --- | --- |
| `proton_list_folders` | read | Lists all IMAP mailboxes via `LIST`. |
| `proton_list_recent` | read | Fetches header summaries for the newest `limit` messages (up to 200) in one mailbox. |
| `proton_search_emails` | read | Runs structured IMAP `UID SEARCH` filters and returns up to 500 header summaries. |
| `proton_read_email` | read (write if `mark_seen=true`) | Fetches full message, returns wrapped plain text and optional raw HTML, optionally sets `\Seen`. |
| `proton_download_attachment` | write, destructive | Decodes an attachment and writes raw bytes to any caller-supplied `save_path` on disk (`acknowledged=true` gate). |
| `proton_flag_email` | write | Mutates `\Seen` or `\Flagged` flags via `UID STORE` with no confirmation gate. |
| `proton_move_email` | write, destructive | Moves a UID via `UID MOVE`, falling back to `UID COPY`, `\Deleted`, and mailbox-wide `EXPUNGE`. |
| `proton_delete_email` | write, destructive | Moves a UID to Trash, or permanently deletes via `\Deleted` and `EXPUNGE` when `expunge=true` (`acknowledged=true` gate). |
| `proton_send_email` | write, destructive, outbound | Composes an email, sends it via Bridge SMTP (`smtplib.SMTP`), and appends a copy to `Sent` (`acknowledged=true` gate). |
| `proton_create_draft` | write | Appends a composed message to `Drafts` (`acknowledged=true` required for non-self recipients). |

### Network calls and TLS handling

`proton_bridge_mcp.py` makes three network connection calls:

1. `_learn_cert()` (`lines 256 to 265`): connects `imaplib.IMAP4(BRIDGE_HOST, BRIDGE_IMAP_PORT, timeout=10)` and runs `starttls` with `ssl.CERT_NONE` during trust-on-first-use certificate capture.
2. `_ImapPool.connect()` (`lines 308 to 315`): connects `imaplib.IMAP4(BRIDGE_HOST, BRIDGE_IMAP_PORT, timeout=30)` (default port `1143`, configurable via `PROTON_BRIDGE_IMAP_PORT`) and runs `starttls(ssl_context=_ssl_context())`.
3. `proton_send_email._smtp_send()` (`lines 1268 to 1275`): connects `smtplib.SMTP(BRIDGE_HOST, BRIDGE_SMTP_PORT, timeout=30)` (default port `1025`, configurable via `PROTON_BRIDGE_SMTP_PORT`) and runs `starttls(context=_ssl_context())`.

Two host and TLS flaws stand out:

1. Configurable Bridge host (`proton_bridge_mcp.py`, line 90): `BRIDGE_HOST = os.environ.get("PROTON_BRIDGE_HOST", "127.0.0.1")` allows redirecting both IMAP and SMTP traffic (including `LOGIN` credentials) to a non-loopback host. Worse, when `PROTON_BRIDGE_TLS_POLICY=best_effort` and no certificate file is found, `_ssl_context()` (`lines 189 to 197`) logs `"localhost connection only"` without checking whether `BRIDGE_HOST` is `127.0.0.1`, permitting unverified `CERT_NONE` authentication over the network.
2. Downgradable and non-atomic TLS pinning (`lines 95, 158 to 197, 276 to 283`): `PROTON_BRIDGE_TLS_POLICY=best_effort` disables certificate verification, and `_learn_cert()` writes `cert.pem` with default permissions before calling `os.chmod(out_path, 0o600)` while ignoring `OSError`. `_locate_bridge_cert()` also skips file ownership and `0600` permission checks before trusting a certificate path.

In addition, `bootstrap.py` (`lines 196 and 271`) makes two `imaplib.IMAP4("127.0.0.1", 1143)` calls during interactive setup and runs `pip install` over HTTPS against PyPI (`lines 165 to 176`).

### Credential handling

At runtime, `_resolve_password()` (`proton_bridge_mcp.py`, lines 120 to 153) invokes `/usr/bin/security find-generic-password -s <service> -a <user> -w` to read from the macOS Keychain, falling back to `os.environ.get("PROTON_BRIDGE_PASS")`. Four credential-handling issues affect this design:

1. Password in process `argv` during setup (`setup_keychain.sh`, line 34; `bootstrap.py`, line 255): both setup scripts invoke `/usr/bin/security add-generic-password ... -w <password>`, exposing the Bridge password in the OS process table (`ps`) for the duration of the command.
2. Over-broad macOS Keychain ACL (`setup_keychain.sh`, line 33; `bootstrap.py`, line 255): passing `-T /usr/bin/security` grants password-free read access to the system `/usr/bin/security` binary itself. Contrary to the claim in `README.md` (line 154), any local process running under the same macOS UID can run `/usr/bin/security find-generic-password -s proton_bridge_mcp -w` and retrieve the Bridge password without a Keychain prompt. Windows Credential Manager and Linux Secret Service are unsupported.
3. Plaintext password retention and `repr` exposure (`proton_bridge_mcp.py`, lines 301 to 306 and 899 to 910): `_ImapPool` is a `@dataclass` storing `password: str = ""` without `repr=False`, and `_lifespan()` yields `{"smtp_user": BRIDGE_USER, "smtp_pass": pw}` into the FastMCP request context alongside `PROTON_BRIDGE_PASS` in the process environment.
4. Raw exception forwarding (`lines 951, 979, 1020, 1094, 1141, 1175, 1206, 1244, 1306, 1363`): every tool catches `Exception as e` and returns `f"Error: {type(e).__name__}: {e}"` verbatim to the model.

### Dependencies

`requirements.in` declares 2 direct dependencies (`mcp[cli]<2` and `pydantic`), which resolve in `requirements.txt` to 37 hash-pinned runtime packages (2 direct and 35 transitive; `requirements-dev.txt` resolves 42 packages). Using `mcp[cli]==1.30.0` pulls in an ASGI HTTP server stack (`uvicorn`, `starlette`, `sse-starlette`, `python-multipart`), an async HTTP client (`httpx`, `httpcore`, `h11`), JWT and cryptography packages (`pyjwt`, `cryptography`, `cffi`, `pycparser`), plus CLI helpers (`typer`, `click`, `rich`, `shellingham`), none of which a stdio-only server requires. `pyproject.toml` leaves dependencies unpinned (`mcp[cli] >= 1.0, < 2`, `pydantic >= 2.0`), while `install.sh` and `bootstrap.py` enforce `pip install --require-hashes -r requirements.txt` without `--only-binary :all:` (permitting sdist PEP 517 build hooks if a binary wheel is unavailable on the target platform). All packages pass `pip-audit --strict`.

### Outbound traffic and telemetry

The Python server contains no telemetry or update checks, though `proton_send_email` submits outbound mail through Bridge SMTP (and to an arbitrary host if `PROTON_BRIDGE_HOST` is set). In CI, however, `.github/workflows/ci.yml` (`lines 202 and 311 to 320`) defines `TIGER_WATCH_URL` (`https://tiger-watch.fly.dev`) and uploads `sbom.spdx.json` to `${TIGER_WATCH_URL}/sbom/upload` on pushes to `main` whenever `TIGER_WATCH_API_KEY` is configured.

### Email content handling

`proton_read_email` caps plain and HTML bodies at `MAX_BODY_CHARS = 250_000` (`line 99`), strips zero-width and bidirectional override characters via `_strip_invisibles()` (`lines 390 to 410`), parses SPF/DKIM/DMARC tokens from `Authentication-Results`, and wraps body strings in `<UNTRUSTED_EMAIL_BODY_<6-hex-nonce> ...>` tags (`lines 413 to 436`). `proton_list_recent` caps results at `200` and `proton_search_emails` at `500`. No remote images or links are fetched by the server.

Six content-handling and IMAP injection flaws affect `proton-bridge-mcp`:

1. No HTML-to-text conversion (`lines 572 to 610, 1065 to 1090`): the server never strips HTML tags. For HTML-only emails, `body_text` returns `""`, forcing the client to pass `include_html=True` and ingest up to 250,000 characters of raw HTML and hidden prompt-injection markup.
2. Opening-tag attribute breakout and unwrapped headers (`lines 423 to 436`): `_wrap_untrusted()` replaces `"` with `'` inside `subject` and `source` attributes yet leaves `>` and newlines unescaped, so a crafted `Subject: >` breaks out of the opening `<UNTRUSTED_EMAIL_BODY_...>` tag. Headers in `list_recent` and `search_emails` are not wrapped at all, and the 24-bit nonce (`token_hex(3)`) is short.
3. Silent body truncation (`lines 607 to 608`): bodies over `250,000` characters are sliced with no `truncated` field and no truncation marker.
4. Arbitrary-path attachment write and LLM-boolean gating (`lines 692 to 709, 1097 to 1141`): `proton_download_attachment` writes untrusted attachment bytes to any filesystem path, and there is no safe attachment text-extraction tool. All four destructive gates (`proton_send_email`, `proton_delete_email`, `proton_create_draft`, `proton_download_attachment`) rely on `acknowledged: bool`, a parameter chosen by the model itself instead of an out-of-band confirmation token.
5. Permanent deletion via `EXPUNGE` (`lines 1196 to 1198, 1220 to 1238`): both `proton_delete_email(expunge=True)` and the `COPY` fallback in `proton_move_email` and `proton_delete_email` call `client.expunge()`, permanently deleting every `\Deleted`-flagged message in the selected mailbox.
6. IMAP CRLF and UID-range injection (`lines 467 to 468, 685 to 787`): `_quote()` escapes `\` and `"` without rejecting `\r` or `\n`, and `uid: str` accepts arbitrary strings such as `1:*` (affecting all messages in a mailbox) or space-separated IMAP arguments.

### Maintenance signals

The repository has 26 commits between 2026-05-07 and 2026-12-05 and one tagged release (`v0.3.0`), licensed under MIT (`Copyright (c) 2026 Mike Harris`). `tests/test_helpers.py` contains 67 unit tests for pure string, search, and Pydantic helpers, with zero tests covering network protocols, Keychain calls, or MCP tool execution. CI (`.github/workflows/ci.yml`) pins actions to commit SHAs and runs `compileall`, manifest JSON checks, `--require-hashes` installs, `pytest` on Ubuntu (Python 3.10 and 3.14, never on macOS), `bandit`, `pip-audit --strict`, and Trivy SBOM generation; it runs no type checker or secret scanner.

## Recommendation and Phase 2 hardening plan

Fork `fbossiere/proton-safe-mcp` from commit `d6e5b0021925c34871728908c4d4274238dda401` (`v2.4.2`) into `eric-sabe` and apply the numbered changes below on a hardening branch in small, reviewable commits. Before starting Phase 2, confirm two choices left bracketed in the request: your target host OS (detected workspace OS is macOS) and whether sending should be draft-only (no SMTP code at all) or allowed behind a two-step out-of-band confirmation token.

1. Prune non-server subsystems and dead dependencies: delete `src/proton_safe_mcp/desktop/`, `src/proton_safe_mcp/onboarding/`, `plugins/`, `.agents/`, `packaging/`, `docs/`, `mkdocs.yml`, `glama.json`, `server.json`, `.github/workflows/docs.yml`, `.github/workflows/release.yml`, and their corresponding test files. Remove the six unused direct pins (`authlib`, `certifi`, `dnspython`, `joserfc`, `msgpack`, `opentelemetry-api`) along with the `desktop`, `docs`, and `packaging` optional dependency groups from `pyproject.toml`.
2. Lock `127.0.0.1` as an immutable constant: remove `bridge_host` from `Settings` constructor parameters and bind IMAP (plus SMTP, only if confirmation-gated sending is chosen) directly to `BRIDGE_HOST: Final = "127.0.0.1"`. Reject startup if `PROTON_BRIDGE_HOST` is present in the environment or if any unknown key appears in `config.toml`.
3. Implement Bridge TLS certificate pinning (`0600` TOFU): during `setup`, connect to `127.0.0.1` STARTTLS once, capture Bridge's DER certificate, print its SHA-256 fingerprint, and write the PEM file atomically with `0600` permissions (`O_CREAT | O_NOFOLLOW` on POSIX, protected DACL on Windows) inside the `0700` state directory. In `ProtonBridgeClient.connection()`, enforce `ssl.CERT_REQUIRED` and `TLSVersion.TLSv1_2` against that `0600`-verified pinned certificate with no `CERT_NONE` fallback flag.
4. Enforce OS keychain-only credentials across macOS, Windows, and Linux: remove the `PROTON_BRIDGE_PASSWORD` environment-variable fallback from `secrets.py` and `config.py` (refusing startup if that variable is set without reading its value). Add `Darwin` and `keyring.backends.macOS` to the approved platforms and keyring backends in `secrets.py`, `doctor.py`, and `platform_services/posix.py` so `setup` and `doctor` support macOS Keychain alongside Windows Credential Manager and Linux Secret Service.
5. Align the MCP tool surface to the 12 required tools:
   - Keep `list_folders`.
   - Expand `search_messages` to support optional structured filters (`query`, `from_address`, `to_address`, `subject`, `since`, `before`, `unread_only`, `flagged_only`, `folder`, `limit`) so folder browsing and search share one bounded tool, and remove `list_messages`, `mailbox_status`, `list_sender_addresses`, and `get_reply_context`.
   - Rename `read_message` to `get_message` and bound raw IMAP fetches by checking `RFC822.SIZE` or fetching MIME text parts via `BODYSTRUCTURE` so multi-megabyte attachments are not pulled into memory during message reads.
   - Add `get_thread` to fetch all messages sharing a thread (`Message-ID`, `In-Reply-To`, `References`) within per-message and per-thread size caps.
   - Add `list_attachments` (metadata only via `BODYSTRUCTURE` or bounded MIME walk) and rename `extract_attachment_text` to `get_attachment_text` (retaining PDF and plain-text/CSV in-memory extraction with byte, page, and character caps).
   - Remove the four outgoing attachment-staging tools (`begin_attachment_upload`, `upload_attachment_chunk`, `finish_attachment_upload`, `discard_attachment`) and `src/proton_safe_mcp/attachments.py`.
   - Rename `create_confirmed_draft` to `create_draft`, retain `update_draft`, and add `delete_draft` (verifying the target resides in `Drafts` and moving it to `Trash` via `UID MOVE`, never `EXPUNGE`).
   - Add `move_message` (`UID MOVE` between validated folders, using `Trash` for deletion and prohibiting `EXPUNGE` or `\Deleted`), `set_flags` (`UID STORE` restricted to `\Seen` for read/unread and `\Flagged` for starred), and `apply_label` (`UID COPY` into a validated Proton `Labels/...` folder without removing the source message).
6. Handle sending policy according to your choice: if draft-only, keep the codebase free of `smtplib` and assert in tests that `smtplib` is never imported; if confirmation-gated sending is chosen, add `request_send_confirmation(draft_message_id)` (which verifies the existing draft in `Drafts`, hashes its frozen headers and body, writes a pending token challenge that you approve out of band via a local CLI subcommand `approve-send`, and sends nothing) plus `send_draft(draft_message_id, confirmation_token)` (which verifies the out-of-band approval and digest match before delivering via `127.0.0.1` Bridge SMTP with the pinned TLS certificate, so no single tool call can both compose and send).
7. Add registration-time `--read-only` mode: add a `--read-only` flag on `serve` (and `read_only = true` option in `config.toml`) that registers only the six read tools (`list_folders`, `search_messages`, `get_message`, `get_thread`, `list_attachments`, `get_attachment_text`) on the `FastMCP` instance so write tools are absent from `tools/list`.
8. Harden prompt-injection hygiene and truncation markers: strip zero-width, bidirectional-override, and control Unicode characters from all decoded headers, attachment filenames, bodies, and extracted attachment text; strip HTML to plain text on every message (including HTML-only messages, discarding `<script>` and `<style>` blocks without fetching remote images or links); append explicit inline `[TRUNCATED: returned X of Y chars]` and `[TRUNCATED: returned N of M matching messages]` markers whenever caps fire; and wrap all third-party email and attachment content in a 128-bit nonce-delimited block (`<UNTRUSTED_EMAIL_DATA_<nonce>> ... </UNTRUSTED_EMAIL_DATA_<nonce>>`) with angle-bracket-escaped metadata.
9. Add an append-only local audit log: write one JSON Lines record per tool invocation to `audit.jsonl` inside the `0700` state directory using `O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW` and `0600` permissions, recording UTC ISO-8601 timestamp, tool name, sanitized arguments with `body_text` redacted to character counts, and outcome status (`ok` or error code).
10. Pin dependencies, expand fake-IMAP security tests, and harden CI and docs: regenerate `uv.lock` with SHA-256 hashes for the trimmed dependency graph (`uv sync --frozen --no-build`); write unit tests against the fake IMAP server proving host immutability, zero password leakage across logs/errors/outputs/audit records, write-tool absence in `--read-only` mode, unreachability of `EXPUNGE` and `\Deleted`, certificate mismatch refusal, and explicit body/search truncation; add `gitleaks` secret scanning alongside `ruff`, `mypy --strict`, `pytest`, and `pip-audit` in `.github/workflows/ci.yml`; and write `README.md` (pinned-commit local checkout config for Claude Desktop and Claude Code, threat model, Bridge password rotation) and `CHANGES.md` while preserving the upstream MIT license and attribution to Francois Bossiere, passing `npx slop-lint` with zero failures and zero warnings.
