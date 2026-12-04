"""End to end: official MCP client -> gateway -> fixture MCP server, with real policy.

The client and the fixture server both come from the official `mcp` package. Decisions
come from a real Open Policy Agent (OPA) server loaded with policy/gateway. These tests
need the `opa` binary on PATH, or OPA_URL pointing at a running server. Without either
they are skipped, unless REQUIRE_OPA=1 (set in CI), which turns the skip into a failure.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from mcp import Client, MCPError, StdioServerParameters

from gateway import audit
from gateway.tokens import TOKEN_META_KEY
from gateway_support import Issuer

pytestmark = pytest.mark.opa

REPO_ROOT = Path(__file__).resolve().parent.parent
POLICY_DIR = REPO_ROOT / "policy" / "gateway"
FIXTURE_SERVER = REPO_ROOT / "tests" / "fixtures" / "vuln_server.py"


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def _wait_until_healthy(url: str, process: subprocess.Popen[bytes]) -> None:
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"opa exited with status {process.returncode}")
        try:
            with urllib.request.urlopen(f"{url}/health", timeout=1) as response:
                if response.status == 200:
                    return
        except (urllib.error.URLError, OSError):
            time.sleep(0.1)
    raise RuntimeError("opa did not become healthy within 15 seconds")


@pytest.fixture(scope="session")
def opa_url() -> Iterator[str]:
    configured = os.environ.get("OPA_URL")
    if configured:
        yield configured
        return
    binary = shutil.which("opa")
    if binary is None:
        message = "opa binary not found on PATH and OPA_URL is not set"
        if os.environ.get("REQUIRE_OPA") == "1":
            pytest.fail(message)
        pytest.skip(message)
    url = f"http://127.0.0.1:{_free_port()}"
    process = subprocess.Popen(
        [binary, "run", "--server", "--addr", url.removeprefix("http://"), str(POLICY_DIR)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        _wait_until_healthy(url, process)
        yield url
    finally:
        process.terminate()
        process.wait(timeout=10)


@dataclass
class Call:
    tool: str
    token: str | None
    arguments: dict[str, Any]


@dataclass
class Result:
    text: str | None = None  # tool output when the call was allowed
    rule: str | None = None  # rule id when the gateway denied the call


class Lab:
    """1 gateway in front of 1 fixture server, with its own issuer and audit log."""

    def __init__(self, tmp_path: Path, policy_url: str) -> None:
        self.issuer = Issuer()
        self.audit_log = tmp_path / "audit.jsonl"
        public_key = self.issuer.write_public_key(tmp_path / "issuer.pub")
        self._server = StdioServerParameters(
            command=sys.executable,
            args=[
                "-m",
                "gateway",
                "run",
                "--policy-url",
                policy_url,
                "--audit-log",
                str(self.audit_log),
                "--public-key",
                str(public_key),
                "--",
                sys.executable,
                str(FIXTURE_SERVER),
            ],
            env=dict(os.environ),
        )

    def run(self, calls: list[Call]) -> list[Result]:
        async def session() -> list[Result]:
            results: list[Result] = []
            async with Client(self._server) as client:
                for call in calls:
                    meta = {TOKEN_META_KEY: call.token} if call.token is not None else None
                    try:
                        reply = await client.call_tool(call.tool, call.arguments, meta=meta)
                    except MCPError as denied:
                        results.append(Result(rule=(denied.error.data or {}).get("rule")))
                    else:
                        results.append(Result(text=reply.content[0].text))
            return results

        return asyncio.run(session())

    def tool_records(self) -> list[dict[str, Any]]:
        lines = self.audit_log.read_text(encoding="utf-8").splitlines()
        return [r for r in map(json.loads, lines) if r["method"] == "tools/call"]

    def verify(self) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "gateway", "audit-verify", str(self.audit_log)],
            capture_output=True,
            text=True,
            check=False,
        )


@pytest.fixture
def lab(tmp_path: Path, opa_url: str) -> Lab:
    return Lab(tmp_path, opa_url)


READ = {"name": "welcome"}


def test_allowed_call_reaches_the_server(lab: Lab) -> None:
    (result,) = lab.run([Call("read_note", lab.issuer.mint(), READ)])
    assert result == Result(text="Welcome to the lab.")
    (record,) = lab.tool_records()
    assert (record["decision"], record["rule"]) == ("allow", "allow.tool_call")
    assert (record["user"], record["session"], record["tool"]) == (
        "user:jeff",
        "sess-1",
        "read_note",
    )


def test_denied_call_never_reaches_the_server(lab: Lab) -> None:
    token = lab.issuer.mint()
    denied, after = lab.run(
        [Call("delete_note", token, READ), Call("read_note", token, READ)],
    )
    assert denied == Result(rule="deny.tool_not_allowlisted")
    # The note is still there, so the server never ran delete_note.
    assert after == Result(text="Welcome to the lab.")
    first, second = lab.tool_records()
    assert (first["tool"], first["decision"], first["rule"]) == (
        "delete_note",
        "deny",
        "deny.tool_not_allowlisted",
    )
    assert second["decision"] == "allow"


def test_missing_token_is_denied(lab: Lab) -> None:
    (result,) = lab.run([Call("read_note", None, READ)])
    assert result == Result(rule="deny.token_missing")
    (record,) = lab.tool_records()
    assert (record["user"], record["session"]) == (None, None)


def test_expired_token_is_denied(lab: Lab) -> None:
    expired = lab.issuer.mint(now=int(time.time()) - 600)
    (result,) = lab.run([Call("read_note", expired, READ)])
    assert result == Result(rule="deny.token_expired")


def test_wrong_audience_token_is_denied(lab: Lab) -> None:
    (result,) = lab.run([Call("read_note", lab.issuer.mint(aud="other-service"), READ)])
    assert result == Result(rule="deny.token_audience")


def test_token_from_another_issuer_is_denied(lab: Lab) -> None:
    (result,) = lab.run([Call("read_note", Issuer().mint(), READ)])
    assert result == Result(rule="deny.token_signature")


def test_audit_chain_verifies(lab: Lab) -> None:
    token = lab.issuer.mint()
    lab.run([Call("read_note", token, READ), Call("delete_note", token, READ)])
    completed = lab.verify()
    assert completed.returncode == 0, completed.stdout
    head = audit.verify_file(lab.audit_log).head
    assert completed.stdout.startswith("OK: ")
    assert completed.stdout.strip().endswith(f"head {head}")


def test_audit_verification_fails_after_a_line_is_altered(lab: Lab) -> None:
    token = lab.issuer.mint()
    lab.run([Call("read_note", token, READ), Call("delete_note", token, READ)])
    assert lab.verify().returncode == 0

    # Rewrite the denied delete_note record so it claims the call was allowed.
    text = lab.audit_log.read_text(encoding="utf-8")
    assert text.count('"decision":"deny"') == 1
    lab.audit_log.write_text(
        text.replace('"decision":"deny"', '"decision":"allow"'), encoding="utf-8"
    )

    completed = lab.verify()
    assert completed.returncode == 1
    assert completed.stdout.startswith("FAIL: line ")
    assert "hash does not match the record" in completed.stdout


def test_nothing_passes_when_the_policy_server_is_unreachable(tmp_path: Path) -> None:
    """Does not use OPA: the gateway points at a port nothing listens on, so even the
    handshake is denied and the client cannot connect."""
    lab = Lab(tmp_path, f"http://127.0.0.1:{_free_port()}")
    with pytest.raises(ExceptionGroup):
        lab.run([Call("read_note", lab.issuer.mint(), READ)])
    records = [json.loads(line) for line in lab.audit_log.read_text().splitlines()]
    assert records
    assert {(r["decision"], r["rule"]) for r in records} == {("deny", "deny.policy_unavailable")}
    assert lab.verify().returncode == 0
