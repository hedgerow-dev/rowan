"""The post-login `next` parameter, followed without a check."""

from flask import Flask, redirect, request, url_for

app = Flask(__name__)


@app.post("/login")
def login():
    target = request.args.get("next", "/")
    return redirect(target)  # expect: http_input


@app.get("/out")
def out():
    return redirect(request.values["url"], code=301)  # expect: http_input


@app.get("/bare")
def bare():
    return redirect("/" + request.args["path"])  # expect: http_input


@app.get("/wrapped")
def wrapped():
    return redirect(request.args["base"] + url_for("index"))  # expect: http_input
