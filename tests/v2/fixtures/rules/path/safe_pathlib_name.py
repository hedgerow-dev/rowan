from pathlib import Path

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("notes")
NOTES = Path("/srv/notes")


@mcp.tool()
def read_note(path: str) -> str:
    """Read a note."""
    return (NOTES / Path(path).name).read_text(encoding="utf-8")


@mcp.tool()
def read_note_stem(path: str) -> str:
    """Read a note using an assigned Path variable's .stem."""
    p = Path(path)
    return (NOTES / f"{p.stem}.md").read_text(encoding="utf-8")


@mcp.tool()
def read_note_resolved_check(path: str) -> str:
    """Read a note after checking resolve().is_relative_to()."""
    p = NOTES / path
    if not p.resolve().is_relative_to(NOTES.resolve()):
        raise ValueError("outside notes dir")
    return p.read_text(encoding="utf-8")


@mcp.tool()
def read_note_chained_var_stem(path: str) -> str:
    """Read a note using .stem on a Path variable chained with expanduser().resolve()."""
    p = Path(path).expanduser().resolve()
    stem = p.stem
    return (NOTES / f"{stem}.md").read_text(encoding="utf-8")


@mcp.tool()
def read_note_chained_inline_stem(path: str) -> str:
    """Read a note using inline Path(...).expanduser().resolve().stem."""
    return (NOTES / f"{Path(path).expanduser().resolve().stem}.md").read_text(encoding="utf-8")
