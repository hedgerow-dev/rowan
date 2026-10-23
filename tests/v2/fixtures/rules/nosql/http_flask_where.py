"""A $where clause built from a query-string value. A quote breaks out of the
string: name = "x' || '1'=='1"."""

from flask import Flask, request
from pymongo import MongoClient

app = Flask(__name__)
db = MongoClient().app


@app.get("/owned")
def owned():
    name = request.args.get("owner", "")
    rows = db.items.find({"$where": f"this.owner == '{name}'"})  # expect: http_input
    return {"n": len(list(rows))}


@app.get("/scored")
def scored():
    expr = request.args["score"]
    pipeline = [
        {
            "$addFields": {
                "score": {
                    "$function": {
                        "body": "function(p) { return " + expr + "; }",  # expect: http_input
                        "args": ["$price"],
                        "lang": "js",
                    }
                }
            }
        }
    ]
    return {"rows": list(db.items.aggregate(pipeline))}
