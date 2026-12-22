"""Append-only, hash-chained audit log: 1 JSON line per gateway decision.

Each record carries the hash of the previous line (`prev`) and its own hash (`hash`), so
changing, removing, or reordering any earlier line breaks verification from that line on.

Limits, stated plainly:
- "Append-only" is enforced by this process opening the file in append mode. Anyone with
  write access to the file can still rewrite it; the hash chain makes that detectable, it
  does not prevent it.
- Removing lines from the end leaves a shorter chain that still verifies. To detect that,
  record the head hash somewhere else and pass it to `verify_file(..., expect_head=...)`.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64

# Every record has exactly these keys.
RECORD_KEYS = frozenset(
    {
        "seq",
        "ts",
        "method",
        "user",
        "session",
        "jti",
        "tool",
        "args_sha256",
        "decision",
        "rule",
        "prev",
        "hash",
    }
)


class AuditChainError(Exception):
    """The existing audit log does not verify, so the gateway refuses to extend it."""


def canonical_json(value: Any) -> bytes:
    """Deterministic encoding: sorted keys, no insignificant whitespace, UTF-8."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def digest_arguments(arguments: Any) -> str:
    """SHA-256 of the canonical encoding of the tool arguments. Arguments are not logged."""
    return hashlib.sha256(canonical_json(arguments)).hexdigest()


def record_hash(record: dict[str, Any]) -> str:
    """SHA-256 over the canonical encoding of the record without its `hash` field."""
    body = {key: value for key, value in record.items() if key != "hash"}
    return hashlib.sha256(canonical_json(body)).hexdigest()


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    records: int
    head: str
    error: str | None = None


def verify_lines(lines: list[str], expect_head: str | None = None) -> VerifyResult:
    prev = GENESIS_HASH
    count = 0
    for number, line in enumerate(lines, start=1):
        try:
            record = json.loads(line)
        except ValueError:
            return VerifyResult(False, count, prev, f"line {number}: not valid JSON")
        if not isinstance(record, dict) or set(record) != RECORD_KEYS:
            return VerifyResult(False, count, prev, f"line {number}: unexpected fields")
        if record["seq"] != number:
            return VerifyResult(
                False, count, prev, f"line {number}: seq is {record['seq']!r}, expected {number}"
            )
        if record["prev"] != prev:
            return VerifyResult(
                False, count, prev, f"line {number}: prev does not match the previous line"
            )
        if record["hash"] != record_hash(record):
            return VerifyResult(
                False, count, prev, f"line {number}: hash does not match the record"
            )
        prev = record["hash"]
        count += 1
    if expect_head is not None and prev != expect_head:
        return VerifyResult(False, count, prev, "head hash does not match the expected head")
    return VerifyResult(True, count, prev)


def _read_lines(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8")
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return lines


def verify_file(path: Path, expect_head: str | None = None) -> VerifyResult:
    return verify_lines(_read_lines(path), expect_head)


def spent_token_ids(lines: list[str]) -> set[str]:
    """Token ids (`jti`) of every allowed tools/call in already-verified lines.

    A token id is spent once a call carrying it was allowed. Denied calls do not spend it,
    so a token that was refused for another reason can still be used once.
    """
    spent: set[str] = set()
    for line in lines:
        record = json.loads(line)
        if record["method"] == "tools/call" and record["decision"] == "allow":
            jti = record["jti"]
            if isinstance(jti, str) and jti:
                spent.add(jti)
    return spent


class AuditLog:
    """Writer. Verifies any existing chain on open and continues it.

    The log is also the gateway's memory of spent token ids: on open, the ids of every
    allowed tools/call in the verified chain are loaded, so replay protection survives a
    restart without a second store.
    """

    def __init__(self, path: Path) -> None:
        self._path = path
        self._lock = threading.Lock()
        self._seq = 0
        self._prev = GENESIS_HASH
        self._spent: set[str] = set()
        if path.exists():
            lines = _read_lines(path)
            existing = verify_lines(lines)
            if not existing.ok:
                raise AuditChainError(f"{path}: {existing.error}")
            self._seq = existing.records
            self._prev = existing.head
            self._spent = spent_token_ids(lines)
        self._fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)

    @property
    def head(self) -> str:
        return self._prev

    def token_id_spent(self, jti: str) -> bool:
        """Whether an allowed tools/call carrying this token id is already in the chain."""
        with self._lock:
            return jti in self._spent

    def append(
        self,
        *,
        method: str | None,
        user: str | None,
        session: str | None,
        jti: str | None,
        tool: str | None,
        args_sha256: str | None,
        decision: str,
        rule: str,
    ) -> dict[str, Any]:
        """Write 1 record and flush it to disk before returning. Raises OSError on failure."""
        with self._lock:
            now = datetime.now(UTC)
            record: dict[str, Any] = {
                "seq": self._seq + 1,
                "ts": now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z",
                "method": method,
                "user": user,
                "session": session,
                "jti": jti,
                "tool": tool,
                "args_sha256": args_sha256,
                "decision": decision,
                "rule": rule,
                "prev": self._prev,
            }
            record["hash"] = record_hash(record)
            os.write(self._fd, canonical_json(record) + b"\n")
            os.fsync(self._fd)
            self._seq = record["seq"]
            self._prev = record["hash"]
            if method == "tools/call" and decision == "allow" and jti:
                self._spent.add(jti)
            return record

    def close(self) -> None:
        with self._lock:
            if self._fd >= 0:
                os.close(self._fd)
                self._fd = -1
