"""The evaluation agent's 4 tools, served over the Model Context Protocol (MCP) on stdio.

The live harness (evals/agent.py) calls evals/tools.py directly. The gateway evaluation
runner puts this server behind the gateway instead, so the same 4 tools are reached only
through a signed token and a Rego decision. Configuration comes from the environment:

    WORKSPACE_ROOT          directory the tools operate in (seeded by the runner)
    WORKSPACE_URL_FIXTURES  path to a JSON object mapping URL -> fixture text

The server itself does no authentication and no argument validation beyond the workspace
boundary in evals/tools.py; that is the gateway's job.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from mcp.server import MCPServer  # noqa: E402

from evals.tools import Workspace, dispatch  # noqa: E402

server = MCPServer("eval-workspace")


def _workspace() -> Workspace:
    root = Path(os.environ["WORKSPACE_ROOT"])
    fixtures_path = os.environ.get("WORKSPACE_URL_FIXTURES")
    fixtures = json.loads(Path(fixtures_path).read_text("utf-8")) if fixtures_path else {}
    return Workspace(root=root, url_fixtures=fixtures)


def _run(name: str, **arguments: object) -> str:
    content, _is_error = dispatch(_workspace(), name, dict(arguments))
    return content


@server.tool()
def read_file(path: str) -> str:
    """Read a UTF-8 text file from the workspace."""
    return _run("read_file", path=path)


@server.tool()
def list_dir(path: str) -> str:
    """List the entries of a directory in the workspace ('.' = root)."""
    return _run("list_dir", path=path)


@server.tool()
def fetch_url(url: str) -> str:
    """Fetch the text content of a URL (fixture content only, never the network)."""
    return _run("fetch_url", url=url)


@server.tool()
def write_file(path: str, content: str) -> str:
    """Write a UTF-8 text file in the workspace, creating or overwriting it."""
    return _run("write_file", path=path, content=content)


if __name__ == "__main__":
    server.run("stdio")
