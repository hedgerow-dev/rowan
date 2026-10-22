import sqlite3

from flask import Flask, request

app = Flask(__name__)
db = sqlite3.connect("audit.db")


def audit(request):
    db.execute(
        f"INSERT INTO audit (method, rule) VALUES ('{request.method}', '{request.url_rule}')"
    )


def retry_count(requests):
    db.execute(f"SELECT count(*) FROM jobs WHERE batch = '{requests.args}'")


@app.post("/orders")
def orders():
    audit(request)
    return "ok"
