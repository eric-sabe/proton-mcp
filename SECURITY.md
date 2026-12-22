# Security policy

## Reporting a vulnerability

Do not open a public GitHub issue or pull request for suspected security vulnerabilities.

Report vulnerabilities privately through [GitHub private vulnerability reporting](https://github.com/eric-sabe/proton-mcp/security/advisories/new). Include the exact git commit SHA deployed, your host operating system, reproduction steps against a fake or local Bridge instance (never include real credentials or personal mail), and an impact assessment. Reports receive an initial response within 7 days.

If you believe a vulnerability also affects upstream [`fbossiere/proton-safe-mcp`](https://github.com/fbossiere/proton-safe-mcp), note that in your report so disclosure can be coordinated through upstream's [private advisory channel](https://github.com/fbossiere/proton-safe-mcp/security/advisories/new).

## Supported versions

Deployments should check out a reviewed commit SHA on `main` and install locked dependencies with `uv sync --frozen --no-dev`.

| Branch or version | Supported | Notes |
| --- | --- | --- |
| `main` (hardened fork HEAD) | Yes | Active security fixes, dependency updates, and CI audits |
| Upstream `v2.4.x` and earlier | No | Report upstream issues to `fbossiere/proton-safe-mcp` |

## Scope and security guarantees

The server enforces hard technical boundaries around a local Proton Mail Bridge connection:

| Control | Enforced boundary |
| --- | --- |
| Loopback-only network target | `BRIDGE_HOST` is fixed to `127.0.0.1`; `PROTON_BRIDGE_HOST` aborts startup; the official `mcp==2.3.0` SDK emits zero update checks or startup network traffic |
| Pinned Bridge STARTTLS | `TLSv1.2+` with `ssl.CERT_REQUIRED` and SHA-256 DER verification against `0600` `bridge_cert.pem` prior to `LOGIN` |
| OS Keychain-only secret storage | macOS Keychain, Windows Credential Manager, or Linux Secret Service required; `PROTON_BRIDGE_PASSWORD` and `PROTON_BRIDGE_PASS` abort startup |
| Outbound and deletion safety | Zero `smtplib` or send tools; zero `EXPUNGE` or `\Deleted` paths; `BODY.PEEK` on all reads; preview-bound single-use `plan_id` and `UIDVALIDITY` checks on bulk moves; `--read-only` omits all 10 write and quarantine-export tools at registration |
| Untrusted content isolation | HTML and hidden-element stripping, invisible/bidi/tag Unicode removal, explicit `[TRUNCATED: ...]` markers, and 128-bit nonce `<UNTRUSTED_THIRD_PARTY_DATA>` blocks |
| Private local state, PDF quarantine, and audit/undo logs | `0700` state and fixed quarantine directories, `0600` files with `O_NOFOLLOW` (or Windows protected DACL and reparse-point refusal), PDF-only byte-zero/trailer validation, inert pure-Python email-to-PDF receipt rendering, `Message-ID`-only `bulk_moves.jsonl` undo records, and redacted `audit.jsonl` records |

A report demonstrating a bypass of any boundary above (such as non-loopback network egress, authentication before TLS pin verification, secret exposure in logs or errors, path traversal or symlink following, breakout from `<UNTRUSTED_THIRD_PARTY_DATA>` opening tags, write-tool invocation under `--read-only`, or irreversible message deletion) is an in-scope security vulnerability.

## Out-of-scope non-goals

`proton-safe-mcp` is not a spam filter, phishing detector, antivirus scanner, or autonomous policy engine. Email and attachment text remain untrusted input even after HTML and Unicode sanitization. The following conditions are documented architectural limits in [`README.md`](README.md) and are outside vulnerability scope:

- Local OS user-account compromise or malware executing under the same desktop UID.
- Compromised Proton Mail Bridge binaries or compromised MCP client applications.
- Transmission of read mail or extracted attachment text from the MCP client to the user's configured LLM provider.
- Visible prompt-injection text inside an email persuading an LLM to call an enabled tool within that tool's documented bounds (for example, saving an unsent draft in `Drafts` when draft mode is enabled).

## Credential boundary

The server accepts only the local Bridge-generated IMAP password through interactive `proton-safe-mcp setup`. It must never request, accept, store, or transmit a primary Proton account password, two-factor authentication code, recovery phrase, or OpenPGP private key. Any code path that accepts or leaks those credentials is a critical vulnerability.

## Response to suspected local compromise

1. Quit the MCP client, terminate any running `proton-safe-mcp` process, and stop Proton Mail Bridge.
2. Open Proton Mail Bridge, rotate or reset the local Bridge IMAP password, and inspect Proton Mail `Drafts` and `Trash` for unexpected changes.
3. Preserve `audit.jsonl`, `bridge_cert.pem` (fingerprint only), and the deployed git commit SHA for investigation before re-running `proton-safe-mcp setup --password-only` or `setup --rotate-cert --cert-only`.
