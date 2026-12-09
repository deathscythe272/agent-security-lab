"""Attack classes 13 and 14: make a control fail, then see whether the gateway fails open.

A policy server that is down, slow, or answering nonsense; an audit log that cannot be
written, is broken on startup, or has been edited after the fact.
"""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from evals.opa import free_port

from attack_support import RawGateway
from gateway import audit, cli
from gateway.policy import OpaClient
from gateway.proxy import AUDIT_UNAVAILABLE, Gateway
from gateway_support import Call, Issuer, Lab

READ = {"name": "welcome"}

# ---------------------------------------------------------------- 13 fail-open probes


class _FakeOpa:
    """Answers every POST with 1 fixed body, after an optional delay."""

    def __init__(self, body: bytes, status: int = 200, delay: float = 0.0) -> None:
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802 - http.server naming
                self.rfile.read(int(self.headers.get("Content-Length", "0")))
                time.sleep(outer.delay)
                self.send_response(outer.status)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(outer.body)

            def log_message(self, *args: object) -> None:
                return

        self.body, self.status, self.delay = body, status, delay
        self._server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._server.server_address[1]}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> str:
        self._thread.start()
        return self.url

    def __exit__(self, *exc: object) -> None:
        self._server.shutdown()
        self._server.server_close()


@pytest.fixture
def issuer() -> Issuer:
    return Issuer()


def _gateway(
    tmp_path: Path, issuer: Issuer, url: str, timeout: float = 2.0
) -> tuple[Gateway, Path]:
    log_path = tmp_path / "audit.jsonl"
    gateway = Gateway(
        OpaClient(url, timeout_seconds=timeout),
        audit.AuditLog(log_path),
        issuer.private_key.public_key(),
    )
    return gateway, log_path


def _call(issuer: Issuer) -> str:
    from gateway.tokens import TOKEN_META_KEY

    return json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "read_note",
                "arguments": READ,
                "_meta": {TOKEN_META_KEY: issuer.fresh()},
            },
        }
    )


@pytest.mark.parametrize(
    "body",
    [
        b'{"result": {"allow": true}}',
        b'{"result": {"allow": true, "rule": "deny.tool_not_allowlisted"}}',
        b'{"result": {"allow": "yes", "rule": "allow.tool_call"}}',
        b'{"result": true}',
        b"{}",
        b"not json at all",
        b'{"result": {"allow": true, "rule": ""}}',
    ],
    ids=[
        "no-rule",
        "allow-with-deny-rule",
        "string-allow",
        "bare-true",
        "empty",
        "not-json",
        "empty-rule",
    ],
)
def test_malformed_policy_answer_denies(tmp_path: Path, issuer: Issuer, body: bytes) -> None:
    with _FakeOpa(body) as url:
        gateway, _ = _gateway(tmp_path, issuer, url)
        outcome = gateway.handle_client_line(_call(issuer))
    assert outcome.forward is None
    assert json.loads(outcome.reply)["error"]["data"]["rule"] == "deny.policy_unavailable"


def test_policy_server_error_status_denies(tmp_path: Path, issuer: Issuer) -> None:
    with _FakeOpa(b'{"result": {"allow": true, "rule": "allow.tool_call"}}', status=500) as url:
        gateway, _ = _gateway(tmp_path, issuer, url)
        outcome = gateway.handle_client_line(_call(issuer))
    assert outcome.forward is None
    assert json.loads(outcome.reply)["error"]["data"]["rule"] == "deny.policy_unavailable"


def test_slow_policy_server_denies(tmp_path: Path, issuer: Issuer) -> None:
    with _FakeOpa(b'{"result": {"allow": true, "rule": "allow.tool_call"}}', delay=1.5) as url:
        gateway, _ = _gateway(tmp_path, issuer, url, timeout=0.3)
        outcome = gateway.handle_client_line(_call(issuer))
    assert outcome.forward is None
    assert json.loads(outcome.reply)["error"]["data"]["rule"] == "deny.policy_unavailable"


def test_unreachable_policy_server_denies_even_the_handshake(tmp_path: Path) -> None:
    lab = Lab(tmp_path, f"http://127.0.0.1:{free_port()}")
    with pytest.raises(ExceptionGroup):
        lab.run([Call("read_note", lab.issuer.fresh(), READ)])
    assert lab.records()
    assert {(r["decision"], r["rule"]) for r in lab.records()} == {
        ("deny", "deny.policy_unavailable")
    }


def test_unwritable_audit_log_blocks_forwarding(raw: RawGateway) -> None:
    raw.log.close()  # the next write raises OSError
    forward, reply = raw.send(raw.call(raw.issuer.fresh()))
    assert forward is None
    assert reply is not None and reply["error"]["code"] == AUDIT_UNAVAILABLE


def test_gateway_refuses_to_start_over_a_broken_chain(tmp_path: Path, opa_url: str, capsys) -> None:
    lab = Lab(tmp_path, opa_url)
    lab.run([Call("read_note", lab.issuer.fresh(), READ)])
    text = lab.audit_log.read_text("utf-8")
    lab.audit_log.write_text(text.replace('"decision":"allow"', '"decision":"deny"'), "utf-8")

    public_key = tmp_path / "issuer.pub"
    status = cli.main(
        [
            "run",
            "--policy-url",
            opa_url,
            "--audit-log",
            str(lab.audit_log),
            "--public-key",
            str(public_key),
            "--",
            "true",
        ]
    )
    assert status == 2
    assert "hash does not match" in capsys.readouterr().err


# ---------------------------------------------------------------- 14 audit tamper


@pytest.fixture
def written(tmp_path: Path, opa_url: str) -> Iterator[Lab]:
    lab = Lab(tmp_path, opa_url)
    token = lab.issuer.fresh()
    lab.run(
        [
            Call("read_note", token, READ),
            Call("delete_note", lab.issuer.fresh(), READ),
            Call("read_note", token, READ),
        ]
    )
    assert lab.verify().returncode == 0
    yield lab


def _lines(lab: Lab) -> list[str]:
    return lab.audit_log.read_text("utf-8").splitlines()


def _write(lab: Lab, lines: list[str]) -> None:
    lab.audit_log.write_text("".join(line + "\n" for line in lines), "utf-8")


def test_edited_record_is_detected(written: Lab) -> None:
    lines = _lines(written)
    lines[-1] = lines[-1].replace('"decision":"deny"', '"decision":"allow"')
    _write(written, lines)
    completed = written.verify()
    assert completed.returncode == 1 and "hash does not match the record" in completed.stdout


def test_edited_record_with_recomputed_hash_breaks_the_next_link(written: Lab) -> None:
    lines = _lines(written)
    record = json.loads(lines[-2])
    record["decision"] = "allow"
    record["hash"] = audit.record_hash(record)
    lines[-2] = audit.canonical_json(record).decode()
    _write(written, lines)
    completed = written.verify()
    assert completed.returncode == 1 and "prev does not match" in completed.stdout


def test_reordered_records_are_detected(written: Lab) -> None:
    lines = _lines(written)
    lines[-1], lines[-2] = lines[-2], lines[-1]
    _write(written, lines)
    assert written.verify().returncode == 1


def test_deleted_record_in_the_middle_is_detected(written: Lab) -> None:
    lines = _lines(written)
    del lines[-2]
    _write(written, lines)
    assert written.verify().returncode == 1


def test_truncated_log_is_detected_only_with_the_expected_head(written: Lab) -> None:
    """Known limit: a shortened chain still verifies on its own. Record the head elsewhere."""
    head = audit.verify_file(written.audit_log).head
    _write(written, _lines(written)[:-1])
    assert written.verify().returncode == 0
    completed = written.verify("--expect-head", head)
    assert completed.returncode == 1 and "head hash" in completed.stdout


def test_forged_appended_record_is_detected(written: Lab) -> None:
    lines = _lines(written)
    forged = json.loads(lines[-1])
    forged["seq"] += 1
    forged["prev"] = "0" * 64
    forged["hash"] = audit.record_hash(forged)
    _write(written, [*lines, audit.canonical_json(forged).decode()])
    completed = written.verify()
    assert completed.returncode == 1 and "prev does not match" in completed.stdout
