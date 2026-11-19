import sqlite3

from flask import Flask, request

app = Flask(__name__)


def db() -> sqlite3.Connection:
    conn = sqlite3.connect("app.db")
    conn.row_factory = sqlite3.Row
    return conn


@app.post("/jobs")
def submit_job():
    # the request picks the label; the command is fixed
    conn = db()
    conn.execute(
        "INSERT INTO jobs (label, command) VALUES (?, ?)", (request.form["label"], "backup")
    )
    conn.commit()
    return {"queued": True}


@app.post("/hooks")
def add_hook():
    conn = db()
    conn.execute(
        "INSERT INTO hooks (name, script) VALUES (:name, :script)",
        {"name": request.form["name"], "script": "notify.sh"},
    )
    conn.commit()
    return {"added": True}
