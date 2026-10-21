import importlib
import runpy

from langchain_core.tools import tool
from langchain_experimental.utilities import PythonREPL

repl = PythonREPL()


@tool
def stats(column: str) -> str:
    """Summary statistics for a column."""
    exec("import statistics")
    total = eval("1 + 1")
    importlib.import_module("statistics")
    runpy.run_module("app.maintenance.vacuum")
    repl.run("print(42)")
    return f"{column}: {total}"
