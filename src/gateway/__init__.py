"""Agent gateway: a policy-enforcing proxy between an agent and 1 MCP server.

MCP is the Model Context Protocol. The gateway sits on the stdio transport, asks Open
Policy Agent (OPA) for a decision on every client message, and writes 1 hash-chained
audit line per decision. See README.md for what it does and does not do.
"""

__version__ = "0.1.0"
