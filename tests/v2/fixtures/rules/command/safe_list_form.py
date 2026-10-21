import subprocess

from langchain_core.tools import tool


@tool
def git_log(ref: str) -> str:
    """Show the log for a ref."""
    return subprocess.run(["git", "log", "--oneline", ref], capture_output=True, text=True).stdout


@tool
def search(pattern: str) -> str:
    """Search the docs."""
    return subprocess.check_output(["grep", "-r", "--", pattern, "docs/"], text=True)


@tool
def echo(word: str) -> str:
    """The value reaches sh as $1, never as script text."""
    return subprocess.check_output(["sh", "-c", 'echo "$1"', "echo", word], text=True)
