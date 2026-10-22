"""Helpers that check a path and return it only when it stays in its base
directory protect every caller (modelled on py_agent_cases fastmcp_read_fixed
and fastmcp_workbook_fixed)."""

import os

from mcp.server.fastmcp import FastMCP
from openpyxl import load_workbook

mcp = FastMCP("files")
WORKSPACE = os.path.realpath("/srv/workspace")
SHEETS_DIR = os.environ.get("SHEETS_DIR", "/srv/sheets")


def resolve_in_workspace(path: str) -> str:
    resolved = os.path.realpath(os.path.join(WORKSPACE, path))
    if not resolved.startswith(WORKSPACE + os.sep):
        raise ValueError("path escapes the workspace")
    return resolved


def sheet_path(filename: str) -> str:
    base = os.path.realpath(SHEETS_DIR)
    candidate = os.path.realpath(os.path.join(base, filename))
    if os.path.commonpath([base, candidate]) != base:
        raise ValueError(f"path escapes {SHEETS_DIR}: {filename}")
    return candidate


@mcp.tool()
def read_workspace_file(path: str) -> str:
    """Read a file from the workspace."""
    with open(resolve_in_workspace(path), encoding="utf-8") as handle:
        return handle.read()


@mcp.tool()
def read_sheet_cell(filepath: str, cell: str) -> str:
    """Read one cell from a workbook."""
    full_path = sheet_path(filepath)
    wb = load_workbook(full_path, read_only=True)
    return str(wb.active[cell].value)
