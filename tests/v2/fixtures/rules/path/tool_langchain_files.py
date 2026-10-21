from pathlib import Path

from langchain_core.tools import tool

WORKSPACE = Path("/srv/agent")


@tool
def read_file(path: str) -> str:
    """Read a file from the workspace."""
    return Path(path).read_text()  # expect: tool_param


@tool("write_note")
def write_note(name: str, body: str) -> str:
    """Save a note in the workspace."""
    target = WORKSPACE / "notes" / name
    with target.open("w") as f:  # expect: tool_param
        f.write(body)
    return "saved"
