import psycopg

from langchain_core.tools import tool

conn = psycopg.connect("dbname=analytics")


@tool
def run_query(sql: str) -> list:
    """Run a read-only SQL query against the analytics database."""
    with conn.cursor() as cur:
        cur.execute(sql)  # expect: tool_param
        return cur.fetchall()


@tool("count_rows")
def count_rows(table: str) -> int:
    """Count the rows in a table."""
    return conn.cursor().execute("SELECT count(*) FROM " + table).fetchone()[0]  # expect: tool_param
