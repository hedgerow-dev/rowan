import os

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("probes")


def run_probe(count: int, label: str) -> str:
    # Only count reaches the shell; caller's label is returned, never run.
    os.system(f"ping -c {int(count)} 127.0.0.1")
    return label


mcp.add_tool(run_probe, name="probes.run")
