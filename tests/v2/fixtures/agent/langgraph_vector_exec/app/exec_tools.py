from langchain_core.tools import tool


@tool
def run_python(code: str) -> str:
    """Run a snippet of Python and return what it printed."""
    exec(code)  # expect: store
    return "done"
