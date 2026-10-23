"""Filters whose values can only be strings or numbers: query-string and form
values, typed FastAPI parameters and string fields of a body model."""

from fastapi import FastAPI
from flask import Flask, request
from pydantic import BaseModel
from pymongo import MongoClient

db = MongoClient().app
app = Flask(__name__)
api = FastAPI()


@app.get("/users")
def users():
    name = request.args.get("name", "")
    rows = db.users.find({"name": name, "team": request.args["team"]})
    return {"n": len(list(rows))}


@app.post("/users/delete")
def delete():
    db.users.delete_many({"email": request.form["email"]})
    return {"ok": True}


class Login(BaseModel):
    username: str
    password: str


@api.post("/login")
def login(body: Login):
    return {"ok": db.users.find_one({"username": body.username, "password": body.password})}


@api.get("/items/{item_id}")
async def item(item_id: str, page: int = 0):
    return db.items.find_one({"_id": item_id, "page": page})
