import os

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("probes")


def run_probe(host: str, count: int) -> str:
    os.system(f"ping -c {int(count)} {host}")  # expect: store
    return "done"


mcp.add_tool(run_probe)
