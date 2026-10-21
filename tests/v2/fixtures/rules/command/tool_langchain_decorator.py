import subprocess

from langchain_core.tools import tool


@tool
def shell(command: str) -> str:
    """Run a shell command and return its output."""
    return subprocess.getoutput(command)  # expect: tool_param


@tool("disk_usage")
def disk_usage(path: str) -> str:
    """Report disk usage for a path."""
    proc = subprocess.run(f"du -sh {path}", shell=True, capture_output=True, text=True)  # expect: tool_param
    return proc.stdout
