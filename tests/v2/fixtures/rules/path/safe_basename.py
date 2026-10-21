import os
from pathlib import Path

from langchain_core.tools import tool

WORKSPACE = Path("/srv/agent")


@tool
def read_file(path: str) -> str:
    """Read a file from the workspace."""
    return (WORKSPACE / os.path.basename(path)).read_text()


@tool
def delete_file(path: str) -> str:
    """Delete a file from the workspace."""
    os.remove(os.path.join("/srv/agent", os.path.basename(path)))
    return "deleted"
