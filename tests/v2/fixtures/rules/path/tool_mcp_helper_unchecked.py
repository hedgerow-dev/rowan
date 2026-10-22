"""Path helpers whose check does not hold: the twins of safe_helper_guard.py
(modelled on py_agent_cases fastmcp_read_vulnerable and
fastmcp_workbook_vulnerable)."""

import os

from mcp.server.fastmcp import FastMCP
from openpyxl import load_workbook

mcp = FastMCP("reports")
REPORTS = "/srv/reports"
BOOKS_DIR = os.environ.get("BOOKS_DIR", "/srv/books")


def report_path(name: str) -> str:
    # No realpath first: "/srv/reports/../../etc/passwd" passes the prefix check.
    joined = os.path.join(REPORTS, name)
    if not joined.startswith(REPORTS + os.sep):
        raise ValueError("path escapes the reports directory")
    return joined


def book_path(filename: str) -> str:
    if os.path.isabs(filename):
        return filename
    return os.path.join(BOOKS_DIR, filename)


@mcp.tool()
def read_report(name: str) -> str:
    """Read a report."""
    with open(report_path(name), encoding="utf-8") as handle:  # expect: tool_param
        return handle.read()


@mcp.tool()
def read_book_cell(filepath: str, cell: str) -> str:
    """Read one cell from a workbook."""
    full_path = book_path(filepath)
    wb = load_workbook(full_path, read_only=True)  # expect: tool_param
    return str(wb.active[cell].value)
