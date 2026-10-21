"""Parameters the framework injects are not model input: FastMCP's Context
and Pydantic AI's RunContext carry the application's own state. A `.tool`
decorator on an object that is not an MCP server or agent is not a tool."""

from dataclasses import dataclass
from pathlib import Path

from mcp.server.fastmcp import Context, FastMCP
from pydantic_ai import Agent, RunContext


@dataclass
class Deps:
    notes_dir: Path


mcp = FastMCP("notes")
agent = Agent("openai:gpt-4o", deps_type=Deps)


@mcp.tool()
def index(ctx: Context) -> str:
    """Return the notes index."""
    root = ctx.request_context.lifespan_context.notes_dir
    return open(root / "index.md", encoding="utf-8").read()


@agent.tool
def notes_index(ctx: RunContext[Deps]) -> str:
    """Return the notes index."""
    return (ctx.deps.notes_dir / "index.md").read_text()


class Registry:
    def tool(self, func):
        return func


registry = Registry()


@registry.tool
def cat(path: str) -> str:
    return open(path).read()
