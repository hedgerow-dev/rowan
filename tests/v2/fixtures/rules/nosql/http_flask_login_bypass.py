"""Flask login against MongoDB. A JSON body of
{"username": "admin", "password": {"$ne": ""}} matches without the password."""

from bson import ObjectId
from flask import Flask, request
from pymongo import MongoClient

app = Flask(__name__)
db = MongoClient()["app"]


@app.post("/login")
def login():
    body = request.get_json()
    user = db.users.find_one(
        {
            "username": body["username"],  # expect: http_input
            "password": body["password"],  # expect: http_input
        }
    )
    return {"ok": user is not None}


@app.post("/search")
def search():
    criteria = request.json.get("filter", {})
    return {"n": db.items.count_documents(criteria)}  # expect: http_input


@app.get("/export")
def export():
    rows = db.items.find(request.args.to_dict())  # expect: http_input
    return {"rows": [str(r["_id"]) for r in rows]}


@app.post("/report")
def report():
    stage = request.json["match"]
    pipeline = [{"$match": stage}, {"$group": {"_id": "$kind", "n": {"$sum": 1}}}]
    return {"rows": list(db.items.aggregate(pipeline))}  # expect: http_input


@app.post("/archive")
def archive():
    data = request.get_json()
    db.items.update_many({"owner": data["owner"]}, {"$set": {"archived": True}})  # expect: http_input
    db.items.delete_one({"_id": ObjectId(data["id"]), "owner": data["owner"]})  # expect: http_input
    return {"ok": True}


@app.post("/check")
def check():
    return str(db.users.find_one({"user": request.json["user"]}))  # expect: http_input
