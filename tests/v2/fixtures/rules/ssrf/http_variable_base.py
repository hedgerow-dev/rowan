"""Input that is the base, or that comes before the base's "/" ends its host."""

import os

import requests
from flask import Flask, request

app = Flask(__name__)
BASE = os.environ["API_BASE"]
PORT = os.environ.get("PORT", "3001")
SCHEME = "https:"
FIXED_NO_SLASH = "https://api.example.com"
BACKSLASH_BASE = "https://api.example.com\\/"


@app.route("/fetch")
def fetch():
    x = request.args["x"]
    requests.get(x + "/v1/items")  # expect: http_input
    requests.get(f"{x}/v1/items")  # expect: http_input
    requests.get(BASE + x)  # expect: http_input
    requests.get(f"{BASE}{x}")  # expect: http_input
    requests.get(f"{BASE}//{x}")  # expect: http_input
    requests.get("https:" + "/" + x)  # expect: http_input
    # A base that is empty or ends in ":", as a literal or a constant: x = "/evil.test"
    requests.get("" + "/" + x)  # expect: http_input
    requests.get(SCHEME + "/" + x)  # expect: http_input
    requests.get(f"{SCHEME}/{x}")  # expect: http_input
    requests.get("%s/%s" % ("https:", x))  # expect: http_input
    requests.get("{}/{}".format("https:", x))  # expect: http_input
    requests.get("{}/{}".format(SCHEME, x))  # expect: http_input
    requests.get(f"http://localhost:{x}/api/tasks")  # expect: http_input
    requests.get(f"http://localhost:{PORT}{x}")  # expect: http_input
    requests.get(f"http://localhost:{PORT}//{x}")  # expect: http_input
    requests.get(f"{FIXED_NO_SLASH}{x}")  # expect: http_input
    requests.get(f"{BACKSLASH_BASE}{x}")  # expect: http_input
    requests.get(f"{BASE}{x}?q=1")  # expect: http_input
    return requests.get("{}{}".format(BASE, x)).text  # expect: http_input
