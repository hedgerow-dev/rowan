"""FastMCP and low-level MCP server tools whose arguments choose a path."""

from pathlib import Path

from mcp.server.fastmcp import Context, FastMCP
from mcp.server.lowlevel import Server
from mcp.types import TextContent
from openpyxl import load_workbook

mcp = FastMCP("files")
server = Server("notes")


@mcp.tool()
def read_file(path: str, ctx: Context) -> str:
    """Read a file from the workspace."""
    with open(path, encoding="utf-8") as handle:  # expect: tool_param
        return handle.read()


@mcp.tool()
async def read_head(path: str, limit: int = 4096) -> str:
    """Read the start of a file."""
    with Path(path).open(encoding="utf-8", errors="ignore") as handle:  # expect: tool_param
        return handle.read(limit)


@mcp.tool()
def read_cell(filepath: str, cell: str) -> str:
    """Read one cell from a workbook."""
    wb = load_workbook(filepath, read_only=True)  # expect: tool_param
    return str(wb.active[cell].value)


@server.call_tool()
async def handle_call_tool(name: str, arguments: dict) -> list[TextContent]:
    if name == "read_note":
        with open(arguments["path"], encoding="utf-8") as handle:  # expect: tool_param
            return [TextContent(type="text", text=handle.read())]
    raise ValueError(name)
