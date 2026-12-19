"""Local administration CLI.

``--config`` selects the managed TOML configuration file. Without ``--config``, settings are
read from environment variables. In both modes the Bridge host is fixed to ``127.0.0.1``,
the Bridge TLS certificate is pinned on disk, and the Bridge password lives in the OS
keychain only.
"""

from __future__ import annotations

import argparse
import dataclasses
import getpass
import sys
from pathlib import Path

from .config import Settings, set_startup_settings
from .errors import ConfigurationError, ProtonMCPError
from .secrets import require_managed_keyring, store_bridge_password
from .tls_pin import learn_bridge_certificate, load_pinned_certificate


def _resolve_config(raw: str | None) -> Path | None:
    if raw is None:
        return None
    path = Path(raw)
    if not path.is_absolute():
        raise ConfigurationError("--config requires an absolute path", code="CONFIG_INVALID")
    return path


def _settings_for(config_path: Path | None) -> Settings:
    if config_path is None:
        return Settings.from_env()
    return Settings.from_config_file(config_path)


def _cmd_setup(
    settings: Settings,
    *,
    rotate_cert: bool = False,
    cert_only: bool = False,
    password_only: bool = False,
) -> int:
    if rotate_cert and password_only:
        raise ConfigurationError(
            "--rotate-cert cannot be combined with --password-only",
            code="CONFIG_INVALID",
        )

    if not cert_only:
        require_managed_keyring()

    if not password_only:
        cert_exists = settings.pinned_cert_path.exists() or settings.pinned_cert_path.is_symlink()
        if rotate_cert or not cert_exists:
            pinned = learn_bridge_certificate(
                settings.imap_port,
                settings.pinned_cert_path,
                overwrite=rotate_cert,
            )
            print(f"Pinned Bridge TLS certificate SHA-256: {pinned.fingerprint}")
        else:
            pinned = load_pinned_certificate(settings.pinned_cert_path)
            print(f"Existing Bridge TLS certificate SHA-256: {pinned.fingerprint}")

    if not cert_only:
        password = getpass.getpass("Proton Bridge generated IMAP password: ")
        confirmation = getpass.getpass("Repeat Bridge password: ")
        if password != confirmation:
            raise ProtonMCPError("Passwords do not match")
        store_bridge_password(settings.bridge_user, password)
        print(f"Bridge credential stored in the OS keyring for {settings.bridge_user}.")
    return 0


def _cmd_serve(settings: Settings, *, read_only: bool = False) -> int:
    if read_only:
        settings = dataclasses.replace(settings, read_only=True)
    # Pin before importing the tool surface because server binds tools at import time.
    set_startup_settings(settings)
    from .server import run

    run()
    return 0


def _cmd_doctor(config_path: Path | None, as_json: bool) -> int:
    from .doctor import run

    return run(config_path=config_path, as_json=as_json)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="proton-safe-mcp",
        description="Hardened draft-only Proton Mail Bridge MCP server.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    config_help = (
        "Absolute path to a managed configuration file. Settings are read from that file "
        "only, and the Bridge credential from the OS keyring only."
    )
    doctor = sub.add_parser("doctor", help="Check the local setup without showing private data")
    doctor.add_argument("--config", help=config_help)
    doctor.add_argument(
        "--json", action="store_true", help="Print a redacted machine-readable report"
    )
    setup = sub.add_parser(
        "setup",
        help="Pin the loopback Bridge TLS certificate and store the Bridge password in the keyring",
    )
    setup.add_argument("--config", help=config_help)
    setup.add_argument(
        "--rotate-cert",
        action="store_true",
        help="Replace an already pinned Bridge TLS certificate",
    )
    mode_group = setup.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--cert-only",
        action="store_true",
        help="Pin or verify the Bridge TLS certificate without prompting for the password",
    )
    mode_group.add_argument(
        "--password-only",
        action="store_true",
        help="Store the Bridge password in the OS keyring without touching the pinned certificate",
    )
    serve = sub.add_parser("serve", help="Run the MCP server over STDIO")
    serve.add_argument("--config", help=config_help)
    serve.add_argument(
        "--read-only",
        action="store_true",
        help="Register read-only mailbox inspection tools only",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        config_path = _resolve_config(args.config)
        if args.command == "doctor":
            return _cmd_doctor(config_path, args.json)
        settings = _settings_for(config_path)
        if args.command == "setup":
            return _cmd_setup(
                settings,
                rotate_cert=args.rotate_cert,
                cert_only=args.cert_only,
                password_only=args.password_only,
            )
        # argparse restricts `command` to the three registered choices.
        return _cmd_serve(settings, read_only=args.read_only)
    except (ProtonMCPError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
