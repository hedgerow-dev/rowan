"""httpx bound to a queue at module level, and to the real module by a match capture
inside the route: the call there sends a request."""

from queue import Queue

import httpx as _httpx
from flask import Flask, request

app = Flask(__name__)
httpx = Queue()
CLIENTS = {"http": _httpx}


@app.route("/fetch")
def fetch():
    match CLIENTS:
        case {"http": httpx}:
            return httpx.get(request.args["url"]).text  # expect: http_input
    return "none"
