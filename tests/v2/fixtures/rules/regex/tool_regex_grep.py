"""An agent tool that greps files with a pattern the model wrote."""

import re
from pathlib import Path

from langchain_core.tools import tool


@tool
def grep(pattern: str) -> list[str]:
    """Return the lines of the notes file that match a regular expression."""
    lines = Path("notes.txt").read_text().splitlines()
    return [line for line in lines if re.search(pattern, line)]  # expect: tool_param
