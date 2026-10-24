"""Input that is the base, or that comes before the base's "/" ends its host."""

import os

import requests
from flask import Flask, request

app = Flask(__name__)
BASE = os.environ["API_BASE"]


@app.route("/fetch")
def fetch():
    x = request.args["x"]
    requests.get(x + "/v1/items")  # expect: http_input
    requests.get(f"{x}/v1/items")  # expect: http_input
    requests.get(BASE + x)  # expect: http_input
    requests.get(f"{BASE}{x}")  # expect: http_input
    requests.get(f"{BASE}//{x}")  # expect: http_input
    requests.get("https:" + "/" + x)  # expect: http_input
    return requests.get("{}{}".format(BASE, x)).text  # expect: http_input
