"""Command line for the agent gateway.

gateway run --policy-url URL --audit-log FILE --public-key FILE -- SERVER_COMMAND...
gateway audit-verify FILE [--expect-head HASH]
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from gateway import audit, tokens
from gateway.policy import OpaClient
from gateway.proxy import Gateway, serve


def _run(args: argparse.Namespace) -> int:
    command = args.server_command
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        print("gateway run: no server command given after --", file=sys.stderr)
        return 2
    try:
        public_key = tokens.load_public_key(args.public_key)
        log = audit.AuditLog(args.audit_log)
    except (OSError, ValueError, audit.AuditChainError) as exc:
        print(f"gateway run: {exc}", file=sys.stderr)
        return 2
    gateway = Gateway(OpaClient(args.policy_url), log, public_key)
    try:
        return serve(command, gateway, sys.stdin.buffer, sys.stdout.buffer)
    finally:
        log.close()


def _audit_verify(args: argparse.Namespace) -> int:
    try:
        result = audit.verify_file(args.file, args.expect_head)
    except OSError as exc:
        print(f"FAIL: {exc}")
        return 1
    if result.ok:
        print(f"OK: {result.records} records, head {result.head}")
        return 0
    print(f"FAIL: {result.error} ({result.records} records verified before the failure)")
    return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="gateway")
    commands = parser.add_subparsers(dest="command", required=True)

    run = commands.add_parser("run", help="proxy 1 MCP server over stdio")
    run.add_argument("--policy-url", required=True, help="base URL of the OPA server")
    run.add_argument("--audit-log", required=True, type=Path, help="audit log file to append to")
    run.add_argument("--public-key", required=True, type=Path, help="issuer Ed25519 public key")
    run.add_argument("server_command", nargs=argparse.REMAINDER, help="-- then the server command")
    run.set_defaults(handler=_run)

    verify = commands.add_parser("audit-verify", help="verify the hash chain of an audit log")
    verify.add_argument("file", type=Path)
    verify.add_argument("--expect-head", help="fail unless the last record has this hash")
    verify.set_defaults(handler=_audit_verify)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":
    sys.exit(main())
