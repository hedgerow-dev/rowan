from langchain_core.tools import tool

from service import Service


@tool
def run_command(command: str) -> str:
    """Run a maintenance command on the host."""
    return Service().execute(command)
