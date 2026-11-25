"""The user picks which entry of the operator's config to use, not the URL in it."""

import json

import requests
from flask import Flask, request

app = Flask(__name__)
ENDPOINTS = json.load(open("endpoints.json"))


@app.route("/chat")
def chat():
    model = request.args["model"]
    if model not in ENDPOINTS:
        return "unknown model", 404
    entry = ENDPOINTS[model]
    return requests.post(entry["api_base"], json={"model": model}, timeout=5).text


@app.route("/status")
def status():
    region = request.headers["X-Region"]
    return requests.get(ENDPOINTS[region]["status_url"], timeout=5).text
