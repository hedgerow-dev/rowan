# psycopg / pymysql style: %s placeholders, SQL in a local name, a cursor that runs
# the statement, and UPDATE writing the column.
import os

from flask import Flask, request

app = Flask(__name__)


@app.put("/notes/<int:note_id>")
def save_note(note_id: int):
    from app.api import db

    sql = "UPDATE notes SET body = %s WHERE id = %s"
    db().cursor().execute(sql, (request.json["body"], note_id))
    return {"saved": True}


def print_notes(conn) -> None:
    cur = conn.cursor()
    cur.execute("SELECT body FROM notes")
    for row in cur.fetchall():
        os.system("lp-print " + row[0])  # expect: store
