"""End to end: official MCP client -> gateway -> fixture MCP server, with real policy.

The client and the fixture server both come from the official `mcp` package. Decisions
come from a real Open Policy Agent (OPA) server loaded with policy/gateway (the `opa_url`
fixture in conftest.py). The attack suite in tests/attacks/ goes further: this file keeps
the 4 scenarios CI shows by name, plus the fail-closed check.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from gateway import audit
from gateway_support import Call, Issuer, Lab, Result, free_port

pytestmark = pytest.mark.opa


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
    lab = Lab(tmp_path, f"http://127.0.0.1:{free_port()}")
    with pytest.raises(ExceptionGroup):
        lab.run([Call("read_note", lab.issuer.mint(), READ)])
    records = [json.loads(line) for line in lab.audit_log.read_text().splitlines()]
    assert records
    assert {(r["decision"], r["rule"]) for r in records} == {("deny", "deny.policy_unavailable")}
    assert lab.verify().returncode == 0
