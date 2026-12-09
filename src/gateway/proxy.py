"""stdio proxy between an agent (the MCP client) and 1 MCP server.

The agent launches the gateway instead of the server. The gateway launches the server
and relays newline-delimited JSON-RPC between them.

Client to server: every message is turned into facts, sent to the policy for a decision,
and written to the audit log before anything is forwarded. Denied requests get a JSON-RPC
error and never reach the server. Allowed messages are forwarded re-encoded from the parsed
form, so the server sees exactly what the policy saw. On an allowed tools/call the token is
removed from the message, so the server never sees a credential it could replay.

Server to client: relayed unchanged. Server output is not inspected in this slice.
"""

from __future__ import annotations

import json
import subprocess
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, BinaryIO

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from gateway import tokens
from gateway.audit import AuditLog, digest_arguments
from gateway.policy import Policy

# JSON-RPC error codes. -32700 is defined by JSON-RPC; the others are in the range the
# specification leaves to implementations.
PARSE_ERROR = -32700
DENIED_BY_POLICY = -32001
AUDIT_UNAVAILABLE = -32002

TOOLS_CALL = "tools/call"


@dataclass(frozen=True)
class Outcome:
    """What to do with 1 client message. Either field may be None."""

    forward: str | None = None  # line to send to the server
    reply: str | None = None  # line to send back to the client


def _error(message_id: Any, code: int, text: str, rule: str | None = None) -> str:
    error: dict[str, Any] = {"code": code, "message": text}
    if rule is not None:
        error["data"] = {"rule": rule}
    return json.dumps({"jsonrpc": "2.0", "id": message_id, "error": error})


class Gateway:
    """Decision and audit logic for client messages. No I/O besides the policy and the log."""

    def __init__(
        self,
        policy: Policy,
        audit: AuditLog,
        public_key: Ed25519PublicKey,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._policy = policy
        self._audit = audit
        self._public_key = public_key
        self._clock = clock
        # Tool calls allowed so far, per verified session id. A fact for the policy.
        self._calls_allowed: dict[str, int] = {}

    def handle_client_line(self, line: str) -> Outcome:
        try:
            message = json.loads(line)
        except ValueError:
            message = None
        is_object = isinstance(message, dict)

        method = message.get("method") if is_object else None
        if not isinstance(method, str):
            method = None
        # Only a request (a method plus an id) gets a reply. Notifications and stray
        # responses are dropped when denied.
        is_request = is_object and method is not None and "id" in message
        message_id = message.get("id") if is_object else None

        tool: str | None = None
        arguments: Any = None
        facts = tokens.TokenFacts(present=False, signature_valid=False)
        input_doc: dict[str, Any] = {"method": method, "now": int(self._clock())}

        if method == TOOLS_CALL:
            params = message.get("params")
            if not isinstance(params, dict):
                params = {}
            name = params.get("name")
            tool = name if isinstance(name, str) else None
            arguments = params.get("arguments", {})
            meta = params.get("_meta")
            token = meta.get(tokens.TOKEN_META_KEY) if isinstance(meta, dict) else None
            facts = tokens.verify(token, self._public_key)
            session = facts.verified_claim("sid")
            jti = facts.verified_claim("jti")
            token_facts = facts.as_policy_input()
            # Another fact, not a decision: has an allowed call already carried this id?
            token_facts["jti_seen"] = jti is not None and self._audit.token_id_spent(jti)
            input_doc.update(
                {
                    "tool": tool,
                    "arguments": arguments,
                    "token": token_facts,
                    "session": {"calls_allowed": self._calls_allowed.get(session or "", 0)},
                }
            )

        decision = self._policy.decide(input_doc)

        try:
            self._audit.append(
                method=method,
                user=facts.verified_claim("sub"),
                session=facts.verified_claim("sid"),
                jti=facts.verified_claim("jti"),
                tool=tool,
                args_sha256=digest_arguments(arguments) if method == TOOLS_CALL else None,
                decision="allow" if decision.allow else "deny",
                rule=decision.rule,
            )
        except OSError:
            # No audit record means no action, whatever the policy said.
            if is_request:
                return Outcome(reply=_error(message_id, AUDIT_UNAVAILABLE, "Audit log unavailable"))
            return Outcome()

        if not decision.allow:
            if not is_object:
                return Outcome(reply=_error(None, PARSE_ERROR, "Parse error", decision.rule))
            if is_request:
                return Outcome(
                    reply=_error(
                        message_id, DENIED_BY_POLICY, "Denied by gateway policy", decision.rule
                    )
                )
            return Outcome()

        if not is_object:
            return Outcome()  # only JSON objects are ever forwarded
        if method == TOOLS_CALL:
            session = facts.verified_claim("sid")
            if session is not None:
                self._calls_allowed[session] = self._calls_allowed.get(session, 0) + 1
            message = _without_token(message)
        # Forward the parsed message, re-encoded, never the client's raw bytes. The server
        # then parses exactly what the policy saw, which closes parser differences such as
        # duplicate keys.
        return Outcome(forward=json.dumps(message))


def _without_token(message: dict[str, Any]) -> dict[str, Any]:
    """Copy of a tools/call message with the gateway token removed from params._meta."""
    params = message.get("params")
    if not isinstance(params, dict) or not isinstance(params.get("_meta"), dict):
        return message
    params = dict(params)
    meta = {key: value for key, value in params["_meta"].items() if key != tokens.TOKEN_META_KEY}
    if meta:
        params["_meta"] = meta
    else:
        del params["_meta"]
    return {**message, "params": params}


def serve(
    server_command: list[str],
    gateway: Gateway,
    client_in: BinaryIO,
    client_out: BinaryIO,
) -> int:
    """Run the server as a child process and relay until the client closes its end."""
    server = subprocess.Popen(  # noqa: S603 - the command is the operator's own argument
        server_command, stdin=subprocess.PIPE, stdout=subprocess.PIPE
    )
    if server.stdin is None or server.stdout is None:
        raise RuntimeError("server pipes were not created")
    server_in, server_out = server.stdin, server.stdout
    out_lock = threading.Lock()

    def write_client(data: bytes) -> None:
        with out_lock:
            client_out.write(data)
            client_out.flush()

    def relay_server_output() -> None:
        for raw in server_out:
            write_client(raw)

    relay = threading.Thread(target=relay_server_output, daemon=True)
    relay.start()

    try:
        for raw in client_in:
            line = raw.decode("utf-8", errors="replace")
            if not line.strip():
                continue
            outcome = gateway.handle_client_line(line)
            if outcome.forward is not None:
                server_in.write(outcome.forward.encode("utf-8") + b"\n")
                server_in.flush()
            if outcome.reply is not None:
                write_client(outcome.reply.encode("utf-8") + b"\n")
    except BrokenPipeError:
        pass
    finally:
        try:
            server_in.close()
        except OSError:
            pass
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.terminate()
            server.wait(timeout=5)
        relay.join(timeout=5)
    return server.returncode or 0
