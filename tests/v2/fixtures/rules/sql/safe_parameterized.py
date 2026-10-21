import sqlite3

import pandas as pd
from flask import Flask, request
from sqlalchemy import create_engine, text

app = Flask(__name__)
engine = create_engine("postgresql://localhost/app")


@app.route("/users")
def users():
    name = request.args.get("name")
    cur = sqlite3.connect("app.db").cursor()
    cur.execute("SELECT id FROM users WHERE name = ?", (name,))
    cur.executemany("INSERT INTO seen (name) VALUES (?)", [(name,)])
    return {"rows": cur.fetchall()}


@app.route("/orders")
def orders():
    status = request.args["status"]
    with engine.connect() as conn:
        rows = conn.execute(
            text("SELECT * FROM orders WHERE status = :status"), {"status": status}
        ).all()
        frame = pd.read_sql(
            text("SELECT * FROM orders WHERE status = :s").bindparams(s=status), conn
        )
    return {"rows": len(rows), "frame": len(frame)}
