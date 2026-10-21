from langchain_core.tools import tool


@tool
def python(code: str) -> str:
    """Run Python code and return the value of `result`."""
    scope: dict = {}
    exec(code, scope)  # expect: tool_param
    return str(scope.get("result"))


@tool("calculator")
def calculator(expression: str) -> str:
    """Evaluate a math expression."""
    return str(eval(expression))  # expect: tool_param
