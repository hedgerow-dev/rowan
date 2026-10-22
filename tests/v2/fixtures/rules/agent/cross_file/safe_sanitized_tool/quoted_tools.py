import os
import shlex

from langchain_core.tools import tool


@tool
def run_shell(command: str) -> str:
    """Echo a command back through the shell, quoted."""
    return os.popen("echo " + shlex.quote(command)).read()
