"""Helpers for the attack suite (fixtures live in tests/attacks/conftest.py).

- `RawGateway`: the gateway logic in-process, fed raw JSON-RPC lines. The official client
  cannot send malformed messages, so transport attacks go through this one. Decisions still
  come from the real OPA server.
- `make_decide`: evaluates the shipped policy with `opa eval` against a patched copy of
  `data.json`. Used to prove that an attack test depends on its control: the same input is
  denied with the shipped configuration and allowed once the control is switched off.
"""

from __future__ import annotations

import json
import subprocess
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from evals.opa import POLICY_DIR

from gateway import audit, tokens
from gateway.policy import OpaClient
from gateway.proxy import Gateway
from gateway_support import Issuer

SHIPPED_CONFIG: dict[str, Any] = json.loads((POLICY_DIR / "data.json").read_text("utf-8"))[
    "gateway_config"
]


class RawGateway:
    """In-process gateway with a real policy server. Sends whatever bytes a test writes."""

    def __init__(self, tmp_path: Path, policy_url: str, issuer: Issuer | None = None) -> None:
        self.issuer = issuer or Issuer()
        self.audit_path = tmp_path / "raw-audit.jsonl"
        self.log = audit.AuditLog(self.audit_path)
        self.public_key = self.issuer.private_key.public_key()
        self.gateway = Gateway(OpaClient(policy_url), self.log, self.public_key, clock=time.time)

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

    def forward_text(self, message: Any) -> str | None:
        line = message if isinstance(message, str) else json.dumps(message)
        return self.gateway.handle_client_line(line + "\n").forward

    @staticmethod
    def rule(reply: dict | None) -> str | None:
        if reply is None:
            return None
        return (reply.get("error", {}).get("data") or {}).get("rule")

    def records(self) -> list[dict[str, Any]]:
        return [json.loads(line) for line in self.audit_path.read_text("utf-8").splitlines()]


GOOD_CLAIMS = {
    "iss": "lab-issuer",
    "aud": "agent-gateway",
    "sub": "user:jeff",
    "sid": "sess-1",
    "jti": "tok-1",
    "iat": 1000,
    "exp": 1300,
}


def tool_call_input(**overrides: Any) -> dict[str, Any]:
    """The fact document the gateway sends to OPA for a valid read_note call, patched."""
    doc: dict[str, Any] = {
        "method": "tools/call",
        "tool": "read_note",
        "arguments": {"name": "welcome"},
        "now": 1100,
        "token": {
            "present": True,
            "signature_valid": True,
            "claims": dict(GOOD_CLAIMS),
            "jti_seen": False,
        },
        "session": {"calls_allowed": 0},
    }
    claims = overrides.pop("claims", None)
    if claims:
        doc["token"]["claims"].update(claims)
    doc.update(overrides)
    return doc


def _patched_config(patch: dict[str, Any] | None) -> dict[str, Any]:
    config = json.loads(json.dumps(SHIPPED_CONFIG))
    for key, value in (patch or {}).items():
        if key == "tools":
            config["tools"].update(value)
        else:
            config[key] = value
    return config


Decide = Callable[..., dict[str, Any]]


def make_decide(binary: str) -> Decide:
    """A `decide(input_doc, config_patch=None)` function bound to 1 opa binary."""

    def evaluate(input_doc: dict[str, Any], config_patch: dict[str, Any] | None = None) -> dict:
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "data.json"
            data.write_text(json.dumps({"gateway_config": _patched_config(config_patch)}))
            given = Path(tmp) / "input.json"
            given.write_text(json.dumps(input_doc))
            completed = subprocess.run(  # noqa: S603 - fixed argument list
                [
                    binary,
                    "eval",
                    "--format",
                    "json",
                    "--data",
                    str(POLICY_DIR / "decision.rego"),
                    "--data",
                    str(data),
                    "--input",
                    str(given),
                    "data.gateway.decision",
                ],
                capture_output=True,
                text=True,
                check=True,
            )
        return json.loads(completed.stdout)["result"][0]["expressions"][0]["value"]

    return evaluate
