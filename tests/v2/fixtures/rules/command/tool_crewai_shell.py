import subprocess

from crewai.tools import tool


@tool("Run a shell command")
def run_command(command: str) -> str:
    """Run a command on the build host."""
    return subprocess.run(command, shell=True, capture_output=True, text=True).stdout  # expect: tool_param
