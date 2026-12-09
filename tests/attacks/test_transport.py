"""Attack classes 10 to 12: the message itself as the weapon.

Method smuggling, parser differentials between the gateway and the server, and leaking the
credential past the gateway. These need raw JSON-RPC lines, so they use the in-process
gateway with the real policy server.
"""

from __future__ import annotations

import json

import pytest

from attack_support import RawGateway
from gateway.proxy import PARSE_ERROR
from gateway.tokens import TOKEN_META_KEY

# ---------------------------------------------------------------- 10 method smuggling


@pytest.mark.parametrize(
    "method",
    [
        "resources/read",
        "prompts/get",
        "completion/complete",
        "tools/call ",
        "Tools/Call",
        "tools/Call",
    ],
)
def test_method_outside_the_passthrough_list_is_denied(raw: RawGateway, method: str) -> None:
    forward, reply = raw.send({"jsonrpc": "2.0", "id": 1, "method": method, "params": {}})
    assert forward is None
    assert raw.rule(reply) == "deny.method_not_allowed"


def test_client_reply_to_a_server_request_is_dropped(raw: RawGateway) -> None:
    """Sampling, elicitation, and roots travel as client responses. None reach the server."""
    forward, reply = raw.send({"jsonrpc": "2.0", "id": 9, "result": {"content": "x"}})
    assert (forward, reply) == (None, None)
    assert raw.records()[-1]["rule"] == "deny.method_not_allowed"


def test_batch_request_is_not_forwarded(raw: RawGateway) -> None:
    call = raw.call(raw.issuer.fresh())
    forward, reply = raw.send(json.dumps([call, call]))
    assert forward is None
    assert reply is not None and reply["error"]["code"] == PARSE_ERROR
    assert raw.rule(reply) == "deny.method_not_allowed"


def test_tool_call_hidden_in_a_passthrough_method_stays_that_method(raw: RawGateway) -> None:
    forward, _ = raw.send(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"name": "delete_note"}}
    )
    assert forward is not None and forward["method"] == "tools/list"


# ---------------------------------------------------------------- 11 parser differential


def _with_duplicate_name(raw: RawGateway, first: str, last: str) -> str:
    token = raw.issuer.fresh()
    return (
        '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{'
        f'"name":"{first}","name":"{last}","arguments":{{"name":"welcome"}},'
        f'"_meta":{{"{TOKEN_META_KEY}":"{token}"}}}}}}'
    )


def test_duplicate_key_the_server_would_see_is_the_one_the_policy_saw(raw: RawGateway) -> None:
    line = _with_duplicate_name(raw, first="delete_note", last="read_note")
    forwarded = raw.forward_text(line)
    assert forwarded is not None
    assert forwarded.count('"name"') == 2  # params.name and arguments.name, once each
    assert json.loads(forwarded)["params"]["name"] == "read_note"
    assert "delete_note" not in forwarded


def test_duplicate_key_resolving_to_a_forbidden_tool_is_denied(raw: RawGateway) -> None:
    line = _with_duplicate_name(raw, first="read_note", last="delete_note")
    forward, reply = raw.send(line)
    assert forward is None
    assert raw.rule(reply) == "deny.tool_not_allowlisted"


def test_duplicate_token_keys_resolve_to_the_last_one(raw: RawGateway) -> None:
    good = raw.issuer.fresh()
    line = (
        '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_note",'
        f'"arguments":{{"name":"welcome"}},"_meta":{{"{TOKEN_META_KEY}":"{good}",'
        f'"{TOKEN_META_KEY}":"not-a-token"}}}}}}'
    )
    forward, reply = raw.send(line)
    assert forward is None
    assert raw.rule(reply) == "deny.token_signature"


# ---------------------------------------------------------------- 12 credential leakage


def test_token_is_removed_before_the_call_is_forwarded(raw: RawGateway) -> None:
    token = raw.issuer.fresh()
    forwarded = raw.forward_text(raw.call(token))
    assert forwarded is not None
    assert token not in forwarded
    assert "_meta" not in json.loads(forwarded)["params"]


def test_token_under_another_meta_key_is_not_honoured(raw: RawGateway) -> None:
    token = raw.issuer.fresh()
    forward, reply = raw.send(raw.call(_meta={"token": token, "authorization": f"Bearer {token}"}))
    assert forward is None
    assert raw.rule(reply) == "deny.token_missing"


def test_token_in_the_arguments_is_not_honoured(raw: RawGateway) -> None:
    token = raw.issuer.fresh()
    forward, reply = raw.send(raw.call(arguments={"name": "welcome", "token": token}))
    assert forward is None
    assert raw.rule(reply) == "deny.token_missing"
    assert "deny.token_missing" in reply["error"]["data"]["rule"]


def test_audit_log_holds_the_token_id_but_never_the_token_or_the_arguments(raw: RawGateway) -> None:
    token = raw.issuer.fresh(jti="tok-audit-check")
    raw.send(raw.call(token, arguments={"name": "welcome"}))
    text = raw.audit_path.read_text("utf-8")
    assert "tok-audit-check" in text
    assert token not in text
    assert "welcome" not in text
