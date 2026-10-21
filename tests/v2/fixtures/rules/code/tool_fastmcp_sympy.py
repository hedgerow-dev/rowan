import sympy
from fastmcp import FastMCP
from sympy import diff, symbols
from sympy.parsing.sympy_parser import parse_expr

mcp = FastMCP("math")
x = symbols("x")


@mcp.tool
def derivative(expression: str) -> str:
    """Differentiate an expression in x."""
    expr = parse_expr(expression.replace("^", "**"), local_dict={"x": x})  # expect: tool_param
    return str(diff(expr, x))


@mcp.tool
async def simplify(expression: str) -> str:
    """Simplify an expression."""
    return str(sympy.simplify(sympy.sympify(expression)))  # expect: tool_param
