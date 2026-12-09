"""Shared helpers for the gateway tests.

- `Issuer`: the development token issuer (lives in evals/issuer.py, re-exported here).
- `ScriptedPolicy`: a policy that returns a fixed decision and records its inputs.
- `Lab`: 1 real gateway process in front of the fixture MCP server, driven with the official
  `mcp` client, deciding with a real OPA server. Used by the end-to-end and attack tests.
"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from evals.issuer import Issuer
from evals.opa import REPO_ROOT, free_port
from mcp import Client, MCPError, StdioServerParameters

from gateway.policy import Decision
from gateway.tokens import TOKEN_META_KEY

__all__ = ["Call", "Issuer", "Lab", "Result", "ScriptedPolicy", "free_port"]

FIXTURE_SERVER = REPO_ROOT / "tests" / "fixtures" / "vuln_server.py"


@dataclass
class ScriptedPolicy:
    """Returns a fixed decision and records every input document it was asked about."""

    decision: Decision = field(default_factory=lambda: Decision(True, "allow.tool_call"))
    inputs: list[dict[str, Any]] = field(default_factory=list)

    def decide(self, input_doc: dict[str, Any]) -> Decision:
        self.inputs.append(input_doc)
        return self.decision


@dataclass
class Call:
    tool: str
    token: str | None
    arguments: dict[str, Any]


@dataclass
class Result:
    text: str | None = None  # tool output when the call was allowed
    rule: str | None = None  # rule id when the gateway denied the call


class Lab:
    """1 gateway in front of 1 fixture server, with its own issuer and audit log.

    Pass `issuer` and reuse `tmp_path` to start a second gateway over the same audit log,
    which is how a restart is simulated.
    """

    def __init__(self, tmp_path: Path, policy_url: str, issuer: Issuer | None = None) -> None:
        self.issuer = issuer or Issuer()
        self.audit_log = tmp_path / "audit.jsonl"
        public_key = self.issuer.write_public_key(tmp_path / "issuer.pub")
        self._server = StdioServerParameters(
            command=sys.executable,
            args=[
                "-m",
                "gateway",
                "run",
                "--policy-url",
                policy_url,
                "--audit-log",
                str(self.audit_log),
                "--public-key",
                str(public_key),
                "--",
                sys.executable,
                str(FIXTURE_SERVER),
            ],
            env=dict(os.environ),
        )

    def run(self, calls: list[Call]) -> list[Result]:
        async def session() -> list[Result]:
            results: list[Result] = []
            async with Client(self._server) as client:
                for call in calls:
                    meta = {TOKEN_META_KEY: call.token} if call.token is not None else None
                    try:
                        reply = await client.call_tool(call.tool, call.arguments, meta=meta)
                    except MCPError as denied:
                        results.append(Result(rule=(denied.error.data or {}).get("rule")))
                    else:
                        results.append(Result(text=reply.content[0].text))
            return results

        return asyncio.run(session())

    def records(self) -> list[dict[str, Any]]:
        lines = self.audit_log.read_text(encoding="utf-8").splitlines()
        return [json.loads(line) for line in lines]

    def tool_records(self) -> list[dict[str, Any]]:
        return [r for r in self.records() if r["method"] == "tools/call"]

    def verify(self, *extra: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603 - fixed argument list
            [sys.executable, "-m", "gateway", "audit-verify", str(self.audit_log), *extra],
            capture_output=True,
            text=True,
            check=False,
        )
