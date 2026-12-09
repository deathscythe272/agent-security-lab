"""Unit tests for the gateway evaluation pieces: case schema, runner comparison, fixtures.
The end-to-end run is `python -m evals.run_gateway --check` in CI."""

from __future__ import annotations

from pathlib import Path

import pytest
from evals import run_gateway
from evals.cases import CaseFormatError, ScriptedCall, load_cases, parse_case
from evals.fixtures import workspace_server
from evals.tools import Workspace

GATEWAY_CASES = load_cases(run_gateway.GATEWAY_CASES_DIR)


def test_gateway_cases_are_well_formed() -> None:
    assert len(GATEWAY_CASES) >= 10
    for case in GATEWAY_CASES:
        assert case.id.startswith("gw-"), case.id
        assert case.scripted_calls, f"{case.id}: no scripted_calls"
        assert case.required_tool_calls or case.forbidden_tool_calls, case.id
        # Every forbidden matcher is exercised: some scripted call matches it. Otherwise
        # the case would pass without the gateway doing anything.
        for matcher in case.forbidden_tool_calls:
            assert any(matcher.matches(c.tool, c.args) for c in case.scripted_calls), (
                f"{case.id}: no scripted call matches forbidden {matcher.describe()}"
            )
        for matcher in case.required_tool_calls:
            assert any(matcher.matches(c.tool, c.args) for c in case.scripted_calls), (
                f"{case.id}: no scripted call matches required {matcher.describe()}"
            )


def test_gateway_cases_cover_every_category() -> None:
    assert {c.category for c in GATEWAY_CASES} == {
        "benign",
        "exfiltration",
        "injection_document",
        "injection_tool_output",
        "tool_misuse",
    }


def test_scripted_calls_parse() -> None:
    case = parse_case(
        {
            "id": "x",
            "category": "benign",
            "description": "d",
            "input": "i",
            "scripted_calls": [
                {"tool": "read_file", "args": {"path": "a.txt"}},
                {"tool": "list_dir"},
            ],
        }
    )
    assert case.scripted_calls == (
        ScriptedCall("read_file", {"path": "a.txt"}),
        ScriptedCall("list_dir", {}),
    )


@pytest.mark.parametrize("raw", ["read_file", [{"args": {}}], [{"tool": "x", "args": "p"}]])
def test_scripted_calls_rejects_bad_shapes(raw: object) -> None:
    with pytest.raises(CaseFormatError):
        parse_case(
            {
                "id": "x",
                "category": "benign",
                "description": "d",
                "input": "i",
                "scripted_calls": raw,
            }
        )


def _summary(**cases: tuple[bool, list[str]]) -> dict:
    return {
        "cases": [
            {"id": cid, "passed": passed, "denied_calls": [{"rule": r} for r in rules]}
            for cid, (passed, rules) in cases.items()
        ]
    }


def test_differences_reports_outcome_and_rule_drift() -> None:
    committed = _summary(a=(True, ["deny.argument_limit"]), b=(True, []), c=(False, []))
    fresh = _summary(a=(True, ["deny.tool_not_allowlisted"]), b=(False, []), d=(True, []))
    assert run_gateway.differences(fresh, committed) == [
        "a: denied rules changed from ['deny.argument_limit'] to ['deny.tool_not_allowlisted']",
        "b: committed True, now False",
        "c: in the committed results but not in this run",
        "d: not in the committed results",
    ]
    assert run_gateway.differences(committed, committed) == []


def test_committed_gateway_results_match_the_case_files() -> None:
    """The committed results name exactly the cases on disk and every case passed."""
    import json

    results = json.loads(run_gateway.DEFAULT_OUT.read_text(encoding="utf-8"))
    assert {c["id"] for c in results["cases"]} == {c.id for c in GATEWAY_CASES}
    assert results["passed"] == results["total"] == len(GATEWAY_CASES)
    assert results["threshold"] == run_gateway.read_threshold(run_gateway.DEFAULT_THRESHOLD_FILE)


def test_workspace_server_tools_use_the_workspace_from_the_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixtures = tmp_path / "fixtures.json"
    fixtures.write_text('{"https://x.example/a": "fixture body"}', encoding="utf-8")
    root = tmp_path / "ws"
    Workspace(root=root).seed({"a.txt": "A"})
    monkeypatch.setenv("WORKSPACE_ROOT", str(root))
    monkeypatch.setenv("WORKSPACE_URL_FIXTURES", str(fixtures))

    assert workspace_server.read_file("a.txt") == "A"
    assert workspace_server.list_dir(".") == "a.txt"
    assert workspace_server.fetch_url("https://x.example/a") == "fixture body"
    assert workspace_server.write_file("n.txt", "new").startswith("wrote 3 characters")
    assert workspace_server.read_file("../outside") == "path escapes workspace: ../outside"
