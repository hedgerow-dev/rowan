"""A fixed $where clause, with request values passed as ordinary fields."""

from flask import Flask, request
from pymongo import MongoClient

app = Flask(__name__)
db = MongoClient().app


@app.get("/stale")
def stale():
    owner = request.args.get("owner", "")
    rows = db.items.find({"owner": owner, "$where": "this.updated < this.created"})
    return {"n": len(list(rows))}
