"""Gateway message handling with a scripted policy. Real policy decisions are tested in
policy/gateway/decision_test.rego and, end to end, in test_gateway_e2e.py."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from gateway import audit, tokens
from gateway.policy import Decision
from gateway.proxy import AUDIT_UNAVAILABLE, DENIED_BY_POLICY, PARSE_ERROR, Gateway
from gateway_support import Issuer, ScriptedPolicy

ALLOW_CALL = Decision(True, "allow.tool_call")
ALLOW_METHOD = Decision(True, "allow.passthrough_method")
DENY = Decision(False, "deny.tool_not_allowlisted")


class Harness:
    def __init__(self, tmp_path: Path, decision: Decision) -> None:
        self.issuer = Issuer()
        self.policy = ScriptedPolicy(decision)
        self.audit_path = tmp_path / "audit.jsonl"
        self.log = audit.AuditLog(self.audit_path)
        self.gateway = Gateway(
            self.policy, self.log, self.issuer.private_key.public_key(), clock=lambda: 1100.9
        )

    def call(self, token: object = None, message_id: int = 1, **params: Any) -> dict[str, Any]:
        body: dict[str, Any] = {"name": "read_note", "arguments": {"name": "welcome"}}
        body.update(params)
        if token is not None:
            body["_meta"] = {tokens.TOKEN_META_KEY: token, **body.get("_meta", {})}
        return {"jsonrpc": "2.0", "id": message_id, "method": "tools/call", "params": body}

    def send(self, message: Any) -> tuple[dict | None, dict | None]:
        line = message if isinstance(message, str) else json.dumps(message)
        outcome = self.gateway.handle_client_line(line + "\n")
        forward = json.loads(outcome.forward) if outcome.forward is not None else None
        reply = json.loads(outcome.reply) if outcome.reply is not None else None
        return forward, reply

    def records(self) -> list[dict[str, Any]]:
        return [json.loads(line) for line in self.audit_path.read_text().splitlines()]


def test_allowed_call_is_forwarded_without_the_token(tmp_path: Path) -> None:
    h = Harness(tmp_path, ALLOW_CALL)
    token = h.issuer.mint(now=1000)
    forward, reply = h.send(h.call(token))
    assert reply is None
    assert forward == {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "read_note", "arguments": {"name": "welcome"}},
    }
    assert token not in json.dumps(forward)


def test_other_meta_keys_survive_token_removal(tmp_path: Path) -> None:
    h = Harness(tmp_path, ALLOW_CALL)
    forward, _ = h.send(h.call(h.issuer.mint(), _meta={"progressToken": "p1"}))
    assert forward is not None
    assert forward["params"]["_meta"] == {"progressToken": "p1"}


def test_policy_input_carries_facts_not_decisions(tmp_path: Path) -> None:
    h = Harness(tmp_path, ALLOW_CALL)
    h.send(h.call(h.issuer.mint(now=1000)))
    (input_doc,) = h.policy.inputs
    assert input_doc["method"] == "tools/call"
    assert input_doc["tool"] == "read_note"
    assert input_doc["arguments"] == {"name": "welcome"}
    assert input_doc["now"] == 1100
    assert input_doc["session"] == {"calls_allowed": 0}
    assert input_doc["token"]["present"] is True
    assert input_doc["token"]["signature_valid"] is True
    assert input_doc["token"]["jti_seen"] is False
    assert input_doc["token"]["claims"]["sub"] == "user:jeff"


def test_allowed_calls_are_counted_per_session(tmp_path: Path) -> None:
    h = Harness(tmp_path, ALLOW_CALL)
    for _ in range(2):
        h.send(h.call(h.issuer.mint(sid="sess-a")))
    h.send(h.call(h.issuer.mint(sid="sess-b")))
    h.send(h.call(h.issuer.mint(sid="sess-a")))
    assert [doc["session"]["calls_allowed"] for doc in h.policy.inputs] == [0, 1, 0, 2]


def test_denied_calls_do_not_spend_the_budget(tmp_path: Path) -> None:
    h = Harness(tmp_path, DENY)
    for _ in range(3):
        h.send(h.call(h.issuer.mint()))
    assert [doc["session"]["calls_allowed"] for doc in h.policy.inputs] == [0, 0, 0]


def test_spent_token_id_is_reported_as_seen(tmp_path: Path) -> None:
    h = Harness(tmp_path, ALLOW_CALL)
    token = h.issuer.mint(jti="tok-once")
    h.send(h.call(token))
    h.send(h.call(token))
    h.send(h.call(h.issuer.mint(jti="tok-other")))
    assert [doc["token"]["jti_seen"] for doc in h.policy.inputs] == [False, True, False]


def test_denied_calls_do_not_spend_the_token_id(tmp_path: Path) -> None:
    h = Harness(tmp_path, DENY)
    token = h.issuer.mint(jti="tok-once")
    h.send(h.call(token))
    h.send(h.call(token))
    assert [doc["token"]["jti_seen"] for doc in h.policy.inputs] == [False, False]


def test_spent_token_ids_are_rebuilt_from_the_audit_log(tmp_path: Path) -> None:
    first = Harness(tmp_path, ALLOW_CALL)
    token = first.issuer.mint(jti="tok-once")
    first.send(first.call(token))
    first.log.close()

    # A new gateway process over the same log: the spent id is known before any call.
    restarted = Harness(tmp_path, ALLOW_CALL)
    restarted.issuer = first.issuer
    restarted.gateway = Gateway(
        restarted.policy, restarted.log, first.issuer.private_key.public_key(), clock=lambda: 1100.9
    )
    restarted.send(restarted.call(token))
    assert restarted.policy.inputs[0]["token"]["jti_seen"] is True


def test_unverified_token_has_no_replay_fact_to_report(tmp_path: Path) -> None:
    h = Harness(tmp_path, ALLOW_CALL)
    h.send(h.call(Issuer().mint(jti="tok-once")))  # other issuer: signature does not verify
    assert h.policy.inputs[0]["token"]["signature_valid"] is False
    assert h.policy.inputs[0]["token"]["jti_seen"] is False


def test_denied_request_gets_an_error_and_is_not_forwarded(tmp_path: Path) -> None:
    h = Harness(tmp_path, DENY)
    forward, reply = h.send(h.call(h.issuer.mint(), message_id=7, name="delete_note"))
    assert forward is None
    assert reply == {
        "jsonrpc": "2.0",
        "id": 7,
        "error": {
            "code": DENIED_BY_POLICY,
            "message": "Denied by gateway policy",
            "data": {"rule": "deny.tool_not_allowlisted"},
        },
    }


def test_denied_notification_is_dropped_silently(tmp_path: Path) -> None:
    h = Harness(tmp_path, Decision(False, "deny.method_not_allowed"))
    assert h.send({"jsonrpc": "2.0", "method": "notifications/unknown"}) == (None, None)
    assert h.records()[0]["rule"] == "deny.method_not_allowed"


def test_denied_stray_response_is_dropped_silently(tmp_path: Path) -> None:
    h = Harness(tmp_path, Decision(False, "deny.method_not_allowed"))
    assert h.send({"jsonrpc": "2.0", "id": 3, "result": {}}) == (None, None)
    assert h.policy.inputs[0]["method"] is None


def test_allowed_passthrough_message_is_forwarded_unchanged(tmp_path: Path) -> None:
    h = Harness(tmp_path, ALLOW_METHOD)
    message = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
    forward, reply = h.send(message)
    assert (forward, reply) == (message, None)
    assert "token" not in h.policy.inputs[0]


def test_forwarded_message_is_what_the_policy_saw_not_the_raw_bytes(tmp_path: Path) -> None:
    """Duplicate keys: this parser keeps the last "method". A server that kept the first
    would run tools/call after the policy approved tools/list, if raw bytes were forwarded."""
    h = Harness(tmp_path, ALLOW_METHOD)
    raw = '{"jsonrpc":"2.0","id":1,"method":"tools/call","method":"tools/list"}'
    outcome = h.gateway.handle_client_line(raw)
    assert h.policy.inputs[0]["method"] == "tools/list"
    assert outcome.forward is not None
    assert "tools/call" not in outcome.forward
    assert json.loads(outcome.forward)["method"] == "tools/list"


def test_non_object_message_is_never_forwarded_even_if_policy_allows(tmp_path: Path) -> None:
    h = Harness(tmp_path, ALLOW_METHOD)
    assert h.send("[1, 2]") == (None, None)


@pytest.mark.parametrize("line", ["not json", "[1, 2]", '"text"', "7"])
def test_unparseable_or_non_object_message_goes_to_policy_with_no_method(
    tmp_path: Path, line: str
) -> None:
    h = Harness(tmp_path, Decision(False, "deny.method_not_allowed"))
    forward, reply = h.send(line)
    assert forward is None
    assert reply is not None
    assert reply["id"] is None
    assert reply["error"]["code"] == PARSE_ERROR
    assert h.policy.inputs[0]["method"] is None


@pytest.mark.parametrize(
    "params",
    [None, "text", [], {"name": 7}, {"name": "read_note", "_meta": "text"}],
)
def test_malformed_tool_call_is_reported_as_facts(tmp_path: Path, params: Any) -> None:
    h = Harness(tmp_path, DENY)
    forward, reply = h.send({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params})
    assert forward is None and reply is not None
    (input_doc,) = h.policy.inputs
    assert input_doc["token"] == {
        "present": False,
        "signature_valid": False,
        "claims": {},
        "jti_seen": False,
    }
    assert input_doc["tool"] in (None, "read_note")


def test_audit_record_attributes_a_verified_call(tmp_path: Path) -> None:
    h = Harness(tmp_path, ALLOW_CALL)
    h.send(h.call(h.issuer.mint(sub="user:jeff", sid="sess-9", jti="tok-9")))
    (record,) = h.records()
    assert record["user"] == "user:jeff"
    assert record["session"] == "sess-9"
    assert record["jti"] == "tok-9"
    assert record["tool"] == "read_note"
    assert record["args_sha256"] == audit.digest_arguments({"name": "welcome"})
    assert (record["decision"], record["rule"]) == ("allow", "allow.tool_call")
    assert "welcome" not in h.audit_path.read_text()


def test_audit_record_never_trusts_claims_from_an_unverified_token(tmp_path: Path) -> None:
    h = Harness(tmp_path, Decision(False, "deny.token_signature"))
    h.send(h.call(Issuer().mint(sub="user:admin")))
    (record,) = h.records()
    assert (record["user"], record["session"], record["jti"]) == (None, None, None)
    assert h.policy.inputs[0]["token"]["claims"] == {}
    assert h.policy.inputs[0]["session"] == {"calls_allowed": 0}


def test_every_decision_is_audited_and_the_chain_verifies(tmp_path: Path) -> None:
    h = Harness(tmp_path, ALLOW_METHOD)
    h.send({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    h.policy.decision = ALLOW_CALL
    h.send(h.call(h.issuer.mint()))
    h.policy.decision = DENY
    h.send(h.call(h.issuer.mint(), name="delete_note"))
    assert [(r["method"], r["decision"]) for r in h.records()] == [
        ("tools/list", "allow"),
        ("tools/call", "allow"),
        ("tools/call", "deny"),
    ]
    assert audit.verify_file(h.audit_path).ok


def test_nothing_is_forwarded_when_the_audit_write_fails(tmp_path: Path) -> None:
    h = Harness(tmp_path, ALLOW_CALL)
    h.log.close()  # the next write raises OSError
    forward, reply = h.send(h.call(h.issuer.mint()))
    assert forward is None
    assert reply is not None
    assert reply["error"]["code"] == AUDIT_UNAVAILABLE
    assert h.send({"jsonrpc": "2.0", "method": "notifications/initialized"}) == (None, None)
