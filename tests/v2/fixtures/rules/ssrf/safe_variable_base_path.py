"""An operator-configured base URL with the input after it and a "/", "?" or "#":
the base's host stands, whatever the input is."""

import os

import requests
from flask import Flask, request

app = Flask(__name__)
BASE = os.environ["API_BASE"]
PORT = os.environ.get("PORT", "3001")
JINA_PREFIX = "https://r.jina.ai/"


class Client:
    def __init__(self, base_url: str):
        self.base_url = base_url


client = Client(os.environ["API_BASE"])


@app.route("/item")
def item():
    x = request.args["id"]
    requests.get(BASE + "/v1/items/" + x)
    requests.get(f"{BASE}/v1/items/{x}?full=1")
    requests.get(f"{client.base_url}/v1/{x}")
    requests.get("{}/v1/items/{}".format(BASE, x))
    requests.get("%s/v1/items/%s" % (BASE, x))
    requests.get(f"http://localhost:{PORT}/api/{x}")
    requests.get(f"{JINA_PREFIX}{x}")
    path = "/v2/code/diff"
    requests.get(f"{BASE}{path}?q={x}")
    return requests.get(f"{BASE}?q={x}").text
