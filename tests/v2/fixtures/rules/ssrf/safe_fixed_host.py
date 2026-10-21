"""Input only in the path or query of a constant scheme and host."""

import requests
from flask import Flask, request

app = Flask(__name__)


@app.route("/user")
def user():
    uid = request.args["id"]
    return requests.get("https://api.example.com/users/" + uid, timeout=5).json()


@app.route("/search")
def search():
    q = request.args["q"]
    url = f"https://search.example.com/v1?q={q}"
    return requests.get(url, timeout=5).json()


@app.route("/repo")
def repo():
    owner = request.args["owner"]
    name = request.args["name"]
    a = requests.get("https://api.github.com/repos/{}/{}".format(owner, name), timeout=5)
    b = requests.get("https://api.github.com/users/%s" % owner, timeout=5)
    return {"repo": a.json(), "owner": b.json()}
