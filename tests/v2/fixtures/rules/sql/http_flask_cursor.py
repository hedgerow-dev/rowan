import sqlite3

from flask import Flask, request

app = Flask(__name__)


@app.route("/users")
def users():
    name = request.args.get("name")
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute(f"SELECT id, email FROM users WHERE name = '{name}'")  # expect: http_input
    return {"rows": cur.fetchall()}


@app.post("/tags")
def tags():
    data = request.get_json()
    conn = sqlite3.connect("app.db")
    rows = [(t,) for t in data["tags"]]
    conn.executemany("INSERT INTO tags (name) VALUES (?) -- " + data["note"], rows)  # expect: http_input
    conn.executescript("DELETE FROM drafts WHERE owner = '%s';" % request.form["owner"])  # expect: http_input
    return "ok"
