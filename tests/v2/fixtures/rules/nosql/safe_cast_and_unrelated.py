"""JSON values cast to a scalar before the filter, or used inside an operator."""

import re

from bson import ObjectId
from flask import Flask, request
from pymongo import MongoClient

app = Flask(__name__)
db = MongoClient().app


@app.post("/login")
def login():
    body = request.get_json()
    user = db.users.find_one(
        {"username": str(body["username"]), "password": str(body["password"])}
    )
    return {"ok": user is not None}


@app.post("/item")
def item():
    body = request.get_json()
    return {"item": db.items.find_one({"_id": ObjectId(body["id"])})}


@app.post("/search")
def search():
    body = request.get_json()
    pattern = re.escape(body["q"])
    return {"rows": list(db.items.find({"name": {"$regex": pattern}}))}


@app.post("/limits")
def limits():
    body = request.get_json()
    return {"rows": list(db.items.find({"price": {"$lt": body["max"]}}))}
