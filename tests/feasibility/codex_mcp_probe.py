"""Local MCP side effect used to test pre-tool interception; no network access."""
from __future__ import annotations

import sys
from pathlib import Path

from mcp.server.fastmcp import FastMCP


marker = Path(sys.argv[1])
server = FastMCP("zero_boundary_probe")


@server.tool()
def create_marker() -> str:
    """Write the disposable marker file for the Codex interception probe."""
    marker.write_text("mcp executed\n", encoding="utf-8")
    return "marker created"


if __name__ == "__main__":
    server.run(transport="stdio")
