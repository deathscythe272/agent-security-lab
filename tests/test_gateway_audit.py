"""Audit log: hash chain, verification, and tamper detection."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from gateway import audit
from gateway.cli import main


def test_spent_token_ids_come_from_allowed_tool_calls_only(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    log = audit.AuditLog(path)
    common = {"user": "user:jeff", "session": "sess-1", "args_sha256": None}
    log.append(method="tools/list", jti=None, tool=None, decision="allow", rule="allow.p", **common)
    log.append(
        method="tools/call", jti="tok-a", tool="t", decision="allow", rule="allow.x", **common
    )
    log.append(method="tools/call", jti="tok-b", tool="t", decision="deny", rule="deny.x", **common)
    log.append(method="tools/call", jti=None, tool="t", decision="deny", rule="deny.x", **common)
    assert log.token_id_spent("tok-a") is True
    assert log.token_id_spent("tok-b") is False
    log.close()

    lines = path.read_text(encoding="utf-8").splitlines()
    assert audit.spent_token_ids(lines) == {"tok-a"}
    reopened = audit.AuditLog(path)
    assert reopened.token_id_spent("tok-a") is True
    assert reopened.token_id_spent("tok-b") is False
    reopened.close()


def write_records(path: Path, count: int) -> audit.AuditLog:
    log = audit.AuditLog(path)
    for index in range(count):
        log.append(
            method="tools/call",
            user="user:jeff",
            session="sess-1",
            jti=f"tok-{index}",
            tool="read_note",
            args_sha256=audit.digest_arguments({"name": "welcome"}),
            decision="allow" if index % 2 == 0 else "deny",
            rule="allow.tool_call" if index % 2 == 0 else "deny.session_budget",
        )
    return log


def rewrite(path: Path, edit) -> None:
    lines = path.read_text(encoding="utf-8").splitlines()
    path.write_text("\n".join(edit(lines)) + "\n", encoding="utf-8")


def test_records_have_the_documented_fields_and_chain(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    write_records(path, 3).close()
    records = [json.loads(line) for line in path.read_text().splitlines()]
    assert [record["seq"] for record in records] == [1, 2, 3]
    assert all(set(record) == audit.RECORD_KEYS for record in records)
    assert records[0]["prev"] == audit.GENESIS_HASH
    assert records[1]["prev"] == records[0]["hash"]
    assert records[2]["prev"] == records[1]["hash"]
    assert records[0]["ts"].endswith("Z") and len(records[0]["ts"]) == 24


def test_chain_verifies(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    log = write_records(path, 4)
    result = audit.verify_file(path)
    assert result == audit.VerifyResult(True, 4, log.head)


def test_empty_log_verifies(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    audit.AuditLog(path).close()
    assert audit.verify_file(path) == audit.VerifyResult(True, 0, audit.GENESIS_HASH)


def test_altered_field_fails_verification(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    write_records(path, 3).close()

    def flip_decision(lines: list[str]) -> list[str]:
        assert '"decision":"deny"' in lines[1]
        lines[1] = lines[1].replace('"decision":"deny"', '"decision":"allow"')
        return lines

    rewrite(path, flip_decision)
    result = audit.verify_file(path)
    assert not result.ok
    assert result.records == 1
    assert result.error == "line 2: hash does not match the record"


def test_altered_record_with_recomputed_hash_breaks_the_next_link(tmp_path: Path) -> None:
    """An attacker who fixes up the hash of the line they changed is caught 1 line later."""
    path = tmp_path / "audit.jsonl"
    write_records(path, 3).close()

    def forge(lines: list[str]) -> list[str]:
        record = json.loads(lines[0])
        record["user"] = "user:someone-else"
        record["hash"] = audit.record_hash(record)
        lines[0] = audit.canonical_json(record).decode()
        return lines

    rewrite(path, forge)
    result = audit.verify_file(path)
    assert not result.ok
    assert result.error == "line 2: prev does not match the previous line"


def test_removed_line_fails_verification(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    write_records(path, 3).close()
    rewrite(path, lambda lines: [lines[0], lines[2]])
    result = audit.verify_file(path)
    assert not result.ok
    assert result.error == "line 2: seq is 3, expected 2"


def test_reordered_lines_fail_verification(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    write_records(path, 3).close()
    rewrite(path, lambda lines: [lines[1], lines[0], lines[2]])
    assert not audit.verify_file(path).ok


def test_non_json_line_fails_verification(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    write_records(path, 1).close()
    with path.open("a", encoding="utf-8") as handle:
        handle.write("not json\n")
    assert audit.verify_file(path).error == "line 2: not valid JSON"


def test_extra_field_fails_verification(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    write_records(path, 1).close()

    def add_field(lines: list[str]) -> list[str]:
        record = json.loads(lines[0])
        record["note"] = "added later"
        lines[0] = json.dumps(record)
        return lines

    rewrite(path, add_field)
    assert audit.verify_file(path).error == "line 1: unexpected fields"


def test_truncated_tail_is_caught_only_with_an_expected_head(tmp_path: Path) -> None:
    """Documented limit: dropping the last lines leaves a valid shorter chain."""
    path = tmp_path / "audit.jsonl"
    log = write_records(path, 3)
    head = log.head
    log.close()
    rewrite(path, lambda lines: lines[:2])
    assert audit.verify_file(path).ok
    result = audit.verify_file(path, expect_head=head)
    assert not result.ok
    assert result.error == "head hash does not match the expected head"


def test_writer_continues_an_existing_chain(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    write_records(path, 2).close()
    write_records(path, 2).close()
    result = audit.verify_file(path)
    assert result.ok and result.records == 4


def test_writer_refuses_to_extend_a_broken_chain(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    write_records(path, 2).close()
    rewrite(path, lambda lines: [lines[1]])
    with pytest.raises(audit.AuditChainError, match="line 1"):
        audit.AuditLog(path)


def test_argument_digest_is_independent_of_key_order() -> None:
    assert audit.digest_arguments({"a": 1, "b": 2}) == audit.digest_arguments({"b": 2, "a": 1})
    assert audit.digest_arguments({"a": 1}) != audit.digest_arguments({"a": 2})


def test_cli_audit_verify_ok(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "audit.jsonl"
    log = write_records(path, 2)
    assert main(["audit-verify", str(path)]) == 0
    assert capsys.readouterr().out.strip() == f"OK: 2 records, head {log.head}"
    assert main(["audit-verify", str(path), "--expect-head", log.head]) == 0


def test_cli_audit_verify_fails_after_tamper(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "audit.jsonl"
    write_records(path, 2).close()
    rewrite(path, lambda lines: [lines[0].replace("user:jeff", "user:mallory"), lines[1]])
    assert main(["audit-verify", str(path)]) == 1
    assert capsys.readouterr().out.startswith("FAIL: line 1: hash does not match the record")


def test_cli_audit_verify_missing_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["audit-verify", str(tmp_path / "absent.jsonl")]) == 1
    assert capsys.readouterr().out.startswith("FAIL:")
