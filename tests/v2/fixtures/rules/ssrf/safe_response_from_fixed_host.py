"""Input sent in the body, params or headers of a request to a host the code chose
does not choose what that host answers, so a URL in the answer is not the user's."""

import aiohttp
import httpx
import requests
from flask import Flask, request

app = Flask(__name__)
CONTROLLER = "http://localhost:21001"


@app.route("/inline")
def inline():
    model = request.args["model"]
    addr = requests.post(CONTROLLER + "/get_worker_address", json={"model": model}).json()["address"]
    return requests.get(addr + "/status", timeout=5).text


@app.route("/assigned")
def assigned():
    prompt = request.args["prompt"]
    created = requests.post("https://api.example.com/v1/predictions", json={"input": prompt})
    poll = created.json()["urls"]["get"]
    return requests.get(poll, timeout=5).text


@app.route("/params")
def params():
    city = request.args["city"]
    with httpx.Client() as client:
        hits = client.get("https://search.example.com/v1", params={"q": city}).json()
    return httpx.get(hits["results"][0]["link"]).text


async def fetch_remote(url, payload, name):
    async with aiohttp.ClientSession() as session:
        async with session.post(url, json=payload) as response:
            return (await response.json())[name]


@app.route("/wrapped")
async def wrapped():
    model = request.args["model"]
    worker = await fetch_remote(CONTROLLER + "/get_worker_address", {"model": model}, "address")
    return requests.get(worker + "/model_details", timeout=5).text


@app.route("/via-local")
def via_local():
    prompt = request.args["prompt"]
    payload = {"input": {"prompt": prompt}}
    payload["input"]["seed"] = 7
    created = requests.post("https://api.example.com/v1/predictions", json=payload).json()
    return requests.get(created["urls"]["get"], timeout=5).text
