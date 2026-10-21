import sqlite3
from dataclasses import dataclass

from pydantic_ai import Agent, RunContext


@dataclass
class Deps:
    conn: sqlite3.Connection


support_agent = Agent("openai:gpt-4o", deps_type=Deps)


@support_agent.tool
def find_tickets(ctx: RunContext[Deps], term: str) -> list:
    """Search tickets by title."""
    cur = ctx.deps.conn.cursor()
    cur.execute(f"SELECT id, title FROM tickets WHERE title LIKE '%{term}%'")  # expect: tool_param
    return cur.fetchall()


@support_agent.tool_plain(retries=2)
def count_by_owner(owner: str) -> int:
    """Count tickets for an owner."""
    conn = sqlite3.connect("tickets.db")
    return conn.execute("SELECT count(*) FROM tickets WHERE owner = '" + owner + "'").fetchone()[0]  # expect: tool_param
