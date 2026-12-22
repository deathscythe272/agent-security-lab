"""Policy client: well-formed decisions pass through, everything else fails closed."""

from __future__ import annotations

import json
import socket
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from gateway.policy import DECISION_PATH, UNAVAILABLE, Decision, OpaClient, parse_decision


class StubOpa:
    """A local HTTP server that answers the decision path with a canned status and body."""

    def __init__(self) -> None:
        self.status = 200
        self.body = b"{}"
        self.requests: list[tuple[str, dict]] = []
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802 - name set by http.server
                length = int(self.headers.get("Content-Length", "0"))
                stub.requests.append((self.path, json.loads(self.rfile.read(length))))
                self.send_response(stub.status)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(stub.body)

            def log_message(self, *args: object) -> None:
                pass

        self._server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._server.server_port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


@pytest.fixture
def stub() -> Iterator[StubOpa]:
    server = StubOpa()
    yield server
    server.close()


def test_allow_decision_is_returned(stub: StubOpa) -> None:
    stub.body = json.dumps({"result": {"allow": True, "rule": "allow.tool_call"}}).encode()
    decision = OpaClient(stub.url).decide({"method": "tools/call"})
    assert decision == Decision(True, "allow.tool_call")
    assert stub.requests == [(DECISION_PATH, {"input": {"method": "tools/call"}})]


def test_deny_decision_is_returned(stub: StubOpa) -> None:
    stub.body = json.dumps({"result": {"allow": False, "rule": "deny.session_budget"}}).encode()
    assert OpaClient(stub.url + "/").decide({}) == Decision(False, "deny.session_budget")


def test_http_error_fails_closed(stub: StubOpa) -> None:
    stub.status = 500
    stub.body = json.dumps({"result": {"allow": True, "rule": "allow.tool_call"}}).encode()
    assert OpaClient(stub.url).decide({}) == UNAVAILABLE


def test_non_json_body_fails_closed(stub: StubOpa) -> None:
    stub.body = b"<html>not json</html>"
    assert OpaClient(stub.url).decide({}) == UNAVAILABLE


def test_unreachable_server_fails_closed() -> None:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    decision = OpaClient(f"http://127.0.0.1:{port}", timeout_seconds=0.5).decide({})
    assert decision == Decision(False, "deny.policy_unavailable")


@pytest.mark.parametrize(
    "body",
    [
        None,
        [],
        {},  # undefined decision: OPA returns no result key
        {"result": None},
        {"result": True},
        {"result": {"allow": True}},
        {"result": {"rule": "allow.tool_call"}},
        {"result": {"allow": "true", "rule": "allow.tool_call"}},
        {"result": {"allow": 1, "rule": "allow.tool_call"}},
        {"result": {"allow": True, "rule": ""}},
        {"result": {"allow": True, "rule": 7}},
        {"result": {"allow": True, "rule": "deny.session_budget"}},  # allow with a deny rule
        {"result": {"allow": False, "rule": "allow.tool_call"}},  # deny with an allow rule
    ],
)
def test_malformed_decision_fails_closed(body: object) -> None:
    assert parse_decision(body) == UNAVAILABLE


@pytest.mark.parametrize("url", ["file:///etc/passwd", "ftp://127.0.0.1", "127.0.0.1:8181", ""])
def test_policy_url_must_be_http(url: str) -> None:
    with pytest.raises(ValueError, match="policy URL must be http or https"):
        OpaClient(url)
