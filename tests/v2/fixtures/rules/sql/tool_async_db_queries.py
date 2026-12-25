import asyncpg
from mcp.server.fastmcp import FastMCP
from sqlmodel import select

mcp = FastMCP("demo")


@mcp.tool()
async def get_schema_info(db_name: str, db_pool: asyncpg.Pool, pg_pool: asyncpg.Pool, conn, session, database) -> str:
    q = f"SELECT * FROM information_schema.tables WHERE TABLE_SCHEMA = '{db_name}'"
    await db_pool.fetch(q)  # expect: tool_param
    await pg_pool.fetch_one(query=q)  # expect: tool_param
    await conn.fetchrow(q)  # expect: tool_param
    await conn.fetchval(q)  # expect: tool_param
    await database.fetch_all(q)  # expect: tool_param
    await database.fetch_val(query=q)  # expect: tool_param
    await conn.copy_from_query(q)  # expect: tool_param
    session.exec(q)  # expect: tool_param
    session.exec(statement=q)  # expect: tool_param
    await conn.fetch("SELECT * FROM t WHERE name = $1", db_name)
    session.exec(select(db_name))
    return "ok"
