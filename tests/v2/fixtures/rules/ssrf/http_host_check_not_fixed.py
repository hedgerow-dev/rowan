"""Host checks that do not fix where requests connects: the parsed hostname, which
urlparse reads past a backslash ("http://127.0.0.1\\@docs.example.com/" has hostname
docs.example.com, and requests connects to 127.0.0.1), and a netloc check on a base
the request then joins a path onto (urljoin(base, "//evil.test/") replaces the host)."""

from urllib.parse import urljoin, urlparse, urlsplit

import requests
from flask import Flask, abort, request

app = Flask(__name__)


@app.route("/inline")
def inline():
    url = request.args["url"]
    if urlparse(url).hostname != "docs.example.com":
        abort(400)
    return requests.get(url, timeout=5).text  # expect: http_input


@app.route("/parsed")
def parsed():
    url = request.args["url"]
    u = urlsplit(url)
    if u.hostname != "docs.example.com":
        abort(400)
    return requests.get(url, timeout=5).text  # expect: http_input


def is_docs(url):
    p = urlparse(url)
    return p.scheme in ("http", "https") and p.hostname == "docs.example.com"


@app.route("/helper")
def helper():
    url = request.args["url"]
    if not is_docs(url):
        abort(400)
    return requests.get(url, timeout=5).text  # expect: http_input


@app.route("/joined")
def joined():
    base = request.args["base"]
    if urlparse(base).netloc != "docs.example.com":
        abort(400)
    return requests.get(urljoin(base, request.args["path"]), timeout=5).text  # expect: http_input
