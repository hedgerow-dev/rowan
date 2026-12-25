import os

from flask import Flask, request

app = Flask(__name__)
PARKED: dict[str, str] = {}


@app.post("/park")
def park():
    PARKED["last"] = request.form["cmd"]
    return "ok"


@app.get("/run")
def run():
    cmd = PARKED.get("last", "")
    os.system(cmd)  # expect: store
    return "ok"
