import sqlite3

from agents import Agent, Runner

sql_agent = Agent(
    name="sql-writer",
    instructions="Translate the question into one SQLite SELECT. Reply with the SQL only.",
)


def answer(question: str) -> list:
    result = Runner.run_sync(sql_agent, question)
    cursor = sqlite3.connect("app.db").cursor()
    cursor.execute(result.final_output)  # expect: llm_output
    return cursor.fetchall()


async def answer_async(question: str) -> list:
    result = await Runner.run(sql_agent, question)
    sql = result.final_output
    conn = sqlite3.connect("app.db")
    return conn.execute(sql).fetchall()  # expect: llm_output
