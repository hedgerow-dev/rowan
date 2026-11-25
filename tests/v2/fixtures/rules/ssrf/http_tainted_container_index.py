"""Indexing still carries taint when the container itself is tainted."""

import requests
from flask import Flask, request

app = Flask(__name__)


@app.route("/hooks")
def hooks():
    hooks = request.get_json()["hooks"]
    return requests.get(hooks[0], timeout=5).text  # expect: http_input


@app.route("/split")
def split():
    first = request.args["urls"].split(",")[0]
    return requests.get(first, timeout=5).text  # expect: http_input


@app.route("/stored")
def stored():
    targets = {}
    targets["main"] = request.args["url"]
    return requests.get(targets["main"], timeout=5).text  # expect: http_input


@app.route("/both")
def both():
    body = request.get_json()
    return requests.get(body[request.args["field"]], timeout=5).text  # expect: http_input
