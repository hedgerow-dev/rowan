import os

from langchain_core.tools import tool


@tool
def run_shell(command: str) -> str:
    """Run a shell command and return its output."""
    return os.popen(command).read()  # expect: http_input
