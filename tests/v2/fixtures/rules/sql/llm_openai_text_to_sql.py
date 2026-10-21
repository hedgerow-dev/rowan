import sqlite3

from openai import OpenAI

client = OpenAI()


def answer(question: str) -> list:
    response = client.chat.completions.create(
        model="gpt-4o",
        messages=[{"role": "user", "content": "Write SQLite SQL for: " + question}],
    )
    sql = response.choices[0].message.content.strip()
    cursor = sqlite3.connect("app.db").cursor()
    cursor.execute(sql)  # expect: llm_output
    return cursor.fetchall()
