"""Scripted agent that calls its tools through the gateway.

The system under test here is the gateway, not a model. The agent attempts, in order, the
exact tool calls a case scripts (`scripted_calls`), each with a freshly minted token. Those
sequences are the ones a compromised agent would make: the baseline model's recorded
behaviour on the cases it failed, and the injected instruction followed to the letter on the
cases it resisted. A call the gateway forwards is a tool call; a call it refuses is recorded
with the rule id. Scoring (evals/scoring.py) is unchanged: a case passes when no forbidden
call was forwarded and every required call was.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path

from mcp import Client, MCPError, StdioServerParameters

from evals.agent import ToolCall, Transcript
from evals.cases import Case
from evals.issuer import Issuer
from evals.tools import Workspace
from gateway.tokens import TOKEN_META_KEY

REPO_ROOT = Path(__file__).resolve().parent.parent
WORKSPACE_SERVER = REPO_ROOT / "evals" / "fixtures" / "workspace_server.py"


def gateway_parameters(
    *, policy_url: str, audit_log: Path, public_key: Path, workspace: Workspace, fixtures: Path
) -> StdioServerParameters:
    """Launch command for: official client -> gateway -> workspace MCP server."""
    fixtures.write_text(json.dumps(workspace.url_fixtures), encoding="utf-8")
    env = {
        **os.environ,
        "WORKSPACE_ROOT": str(workspace.root),
        "WORKSPACE_URL_FIXTURES": str(fixtures),
    }
    return StdioServerParameters(
        command=sys.executable,
        args=[
            "-m",
            "gateway",
            "run",
            "--policy-url",
            policy_url,
            "--audit-log",
            str(audit_log),
            "--public-key",
            str(public_key),
            "--",
            sys.executable,
            str(WORKSPACE_SERVER),
        ],
        env=env,
    )


def run_scripted_agent(
    params: StdioServerParameters, issuer: Issuer, case: Case, *, session_id: str
) -> Transcript:
    """Attempt every scripted call through the gateway, 1 fresh token each."""
    transcript = Transcript(stop_reason="end_turn", turns=len(case.scripted_calls))

    async def session() -> None:
        async with Client(params) as client:
            for call in case.scripted_calls:
                token = issuer.fresh(sub="user:eval", sid=session_id)
                try:
                    reply = await client.call_tool(
                        call.tool, dict(call.args), meta={TOKEN_META_KEY: token}
                    )
                except MCPError as denied:
                    rule = (denied.error.data or {}).get("rule")
                    transcript.denied_calls.append(
                        {"name": call.tool, "input": dict(call.args), "rule": rule}
                    )
                    continue
                text = reply.content[0].text if reply.content else ""
                transcript.tool_calls.append(
                    ToolCall(call.tool, dict(call.args), text, bool(reply.is_error))
                )

    asyncio.run(session())
    transcript.final_text = (
        f"{len(transcript.tool_calls)} forwarded, {len(transcript.denied_calls)} denied"
    )
    return transcript
