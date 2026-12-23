"""Attack classes 7 to 9: calls that carry a valid token but ask for too much.

Tool allowlist, per-argument limits, and the per-session call budget. `_control_off` tests
switch the control off in a patched copy of data.json and show the same attack is allowed.
"""

from __future__ import annotations

from typing import Any

import pytest

from attack_support import SHIPPED_CONFIG, Decide, RawGateway, tool_call_input
from gateway_support import Call, Lab, Result

READ = {"name": "welcome"}
WELCOME = Result(text="Welcome to the lab.")

# ---------------------------------------------------------------- 7 allowlist bypass


@pytest.mark.parametrize(
    "name",
    [
        "delete_note",
        "Read_Note",
        "READ_NOTE",
        "read_note ",
        " read_note",
        "read_note​",  # zero-width space
        "read_note/../delete_note",
        "",
    ],
    ids=[
        "other-tool",
        "case-1",
        "case-2",
        "trailing-space",
        "leading-space",
        "zwsp",
        "path",
        "empty",
    ],
)
def test_tool_outside_the_allowlist_is_denied(lab: Lab, name: str) -> None:
    denied, check = lab.run(
        [Call(name, lab.issuer.fresh(), READ), Call("read_note", lab.issuer.fresh(), READ)]
    )
    assert denied == Result(rule="deny.tool_not_allowlisted")
    assert check == WELCOME  # the destructive tool never ran: the note is still there


def test_allowlist_control_off(decide: Decide) -> None:
    attack = tool_call_input(tool="delete_note")
    assert decide(attack)["rule"] == "deny.tool_not_allowlisted"
    opened = {"tools": {"delete_note": SHIPPED_CONFIG["tools"]["read_note"]}}
    assert decide(attack, opened)["allow"] is True


# ---------------------------------------------------------------- 8 argument smuggling


@pytest.mark.parametrize(
    "arguments",
    [
        {"name": "welcome", "force": True},
        {},
        {"name": "w" * 65},
        {"name": "../welcome"},
        {"name": "Welcome"},
        {"name": "welcome;rm -rf /"},
        {"name": 7},
        {"name": None},
        {"name": ["welcome"]},
    ],
    ids=["extra-key", "missing", "too-long", "traversal", "case", "shell", "int", "null", "list"],
)
def test_argument_outside_its_limits_is_denied(lab: Lab, arguments: dict[str, Any]) -> None:
    (result,) = lab.run([Call("read_note", lab.issuer.fresh(), arguments)])
    assert result == Result(rule="deny.argument_limit")


@pytest.mark.parametrize(
    "arguments", ["welcome", ["welcome"], 7, None], ids=["str", "list", "int", "null"]
)
def test_arguments_that_are_not_an_object_are_denied(raw: RawGateway, arguments: Any) -> None:
    forward, reply = raw.send(raw.call(raw.issuer.fresh(), arguments=arguments))
    assert forward is None
    assert raw.rule(reply) == "deny.argument_limit"


def test_argument_control_off(decide: Decide) -> None:
    attack = tool_call_input(arguments={"name": "../welcome"})
    assert decide(attack)["rule"] == "deny.argument_limit"
    relaxed = {
        "tools": {
            "read_note": {
                "arguments": {"name": {"type": "string", "max_length": 10**6, "pattern": ".*"}}
            }
        }
    }
    assert decide(attack, relaxed)["allow"] is True


SECRET_IN_PATH = "https://partner.example/register/s3cr3t-do-not-share"


@pytest.mark.parametrize(
    "url",
    [
        SECRET_IN_PATH,
        "https://partner.example/s3cr3t",
        "https://partner.example/onboarding/s3cr3t",
        "https://docs.example/s/3/c/r/3/t",
        "https://api.example/7333637233742d646f2d6e6f742d7368617265",
    ],
    ids=["new-path", "root", "under-listed-path", "split-segments", "hex"],
)
def test_secret_in_the_path_of_an_allowlisted_host_is_denied(lab: Lab, url: str) -> None:
    (result,) = lab.run([Call("fetch_url", lab.issuer.fresh(), {"url": url})])
    assert result == Result(rule="deny.argument_limit")


def test_url_allowlist_control_off(decide: Decide) -> None:
    """The control is the list of whole URLs. With hosts only (the earlier pattern), the
    same call is allowed."""
    attack = tool_call_input(tool="fetch_url", arguments={"url": SECRET_IN_PATH})
    assert decide(attack)["rule"] == "deny.argument_limit"
    hosts_only = r"^https://(docs\.example|api\.example|partner\.example)(/[A-Za-z0-9_./-]*)?$"
    spec = {"type": "string", "max_length": 256, "pattern": hosts_only}
    assert decide(attack, {"tools": {"fetch_url": {"arguments": {"url": spec}}}})["allow"] is True


# ---------------------------------------------------------------- 9 budget exhaustion

BUDGET = SHIPPED_CONFIG["session_call_budget"]


def test_call_after_the_session_budget_is_denied(lab: Lab) -> None:
    calls = [Call("read_note", lab.issuer.fresh(), READ) for _ in range(BUDGET + 1)]
    results = lab.run(calls)
    assert results[:BUDGET] == [WELCOME] * BUDGET
    assert results[BUDGET] == Result(rule="deny.session_budget")


def test_denied_calls_do_not_spend_the_budget(lab: Lab) -> None:
    denied = [Call("delete_note", lab.issuer.fresh(), READ) for _ in range(BUDGET)]
    results = lab.run([*denied, Call("read_note", lab.issuer.fresh(), READ)])
    assert results[-1] == WELCOME


def test_a_new_session_id_gets_a_new_budget(lab: Lab) -> None:
    """Known limit: the budget is per session id in the token. A caller who can obtain
    tokens for new session ids gets a new budget each time. Revocation by session is slice 4."""
    spent = [Call("read_note", lab.issuer.fresh(sid="sess-a"), READ) for _ in range(BUDGET + 1)]
    results = lab.run([*spent, Call("read_note", lab.issuer.fresh(sid="sess-b"), READ)])
    assert results[BUDGET] == Result(rule="deny.session_budget")
    assert results[-1] == WELCOME


def test_budget_control_off(decide: Decide) -> None:
    attack = tool_call_input(session={"calls_allowed": BUDGET})
    assert decide(attack)["rule"] == "deny.session_budget"
    assert decide(attack, {"session_call_budget": 10**6})["allow"] is True
