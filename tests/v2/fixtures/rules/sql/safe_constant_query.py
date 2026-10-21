import sqlite3

from openai import OpenAI

client = OpenAI()


def summarize() -> str:
    cur = sqlite3.connect("app.db").cursor()
    cur.execute("SELECT body FROM notes ORDER BY created_at DESC LIMIT 20")
    notes = "\n".join(row[0] for row in cur.fetchall())
    response = client.chat.completions.create(
        model="gpt-4o", messages=[{"role": "user", "content": notes}]
    )
    summary = response.choices[0].message.content
    cur.execute("INSERT INTO summaries (body) VALUES (?)", (summary,))
    return summary
