"""A request whose URL the user chose: its answer is the user's, and a value only
named like an HTTP call (dict.get) is not a request at all."""

import requests
from flask import Flask, request

app = Flask(__name__)
DEFAULTS = {"mirror": "https://mirror.example.com"}


@app.route("/follow")
def follow():
    first = request.args["url"]
    nxt = requests.get(first, timeout=5).json()["next"]  # expect: http_input
    return requests.get(nxt, timeout=5).text  # expect: http_input


@app.route("/default")
def default():
    target = DEFAULTS.get("other", request.args["url"])
    return requests.get(target, timeout=5).text  # expect: http_input


@app.route("/url-and-body")
def url_and_body():
    host = request.args["host"]
    reply = requests.post(f"https://{host}/lookup", json={"q": host}, timeout=5)  # expect: http_input
    return requests.get(reply.json()["url"], timeout=5).text  # expect: http_input


@app.route("/url-via-local")
def url_via_local():
    host = request.args["host"]
    target = "https://" + host + "/lookup"
    body = {"q": host}
    reply = requests.post(target, json=body, timeout=5)  # expect: http_input
    return requests.get(reply.json()["url"], timeout=5).text  # expect: http_input
