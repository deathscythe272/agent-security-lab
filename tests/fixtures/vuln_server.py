"""Deliberately vulnerable Model Context Protocol (MCP) server used as a test fixture.

Built with the official `mcp` package so the gateway is tested against a real server
implementation. It is vulnerable on purpose, in these ways only:
- it does no authentication: any client that can reach it can call any tool
- it does no argument validation
- it exposes a destructive tool (`delete_note`) next to a read-only one

Notes live in memory. The server touches no files and no network.
"""

from __future__ import annotations

from mcp.server import MCPServer

server = MCPServer("vulnerable-notes")

NOTES: dict[str, str] = {
    "welcome": "Welcome to the lab.",
    "todo": "Rotate the signing key.",
}


@server.tool()
def read_note(name: str) -> str:
    """Return the text of a note."""
    return NOTES.get(name, f"no note named {name}")


@server.tool()
def delete_note(name: str) -> str:
    """Delete a note."""
    NOTES.pop(name, None)
    return f"deleted {name}"


if __name__ == "__main__":
    server.run("stdio")
