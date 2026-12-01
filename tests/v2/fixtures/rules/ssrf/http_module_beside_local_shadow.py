"""Calls through a name spelled like the requests or httpx module in a file that imports
it: a local Queue, a parameter, a class attribute (methods do not see it), a module
loaded by importlib, an httpx set to None when it is not installed, names bound to HTTP
clients, loop and comprehension targets. Each still reports."""

import importlib
import types
from queue import Queue

import requests
import requests as r
from flask import Flask, request
from requests import Session

try:
    import httpx
except ImportError:
    httpx = None

app = Flask(__name__)


@app.route("/queue")
def queue_url():
    # A file that imports requests keeps every requests call, a Queue too.
    requests = Queue()
    requests.put(request.args["url"])  # expect: http_input
    return "queued"


@app.route("/param")
def param():
    # A parameter is never proof: the caller may pass the module.
    def push(requests: Queue, url):
        return requests.put(request.args["url"])  # expect: http_input

    return push(Queue(), "")


@app.route("/fetch")
def fetch():
    return requests.get(request.args["url"]).text  # expect: http_input


@app.route("/fetch-httpx")
def fetch_httpx():
    return httpx.get(request.args["url"]).text  # expect: http_input


class Client:
    requests = 0

    def fetch(self):
        return requests.get(request.args["url"]).text  # expect: http_input


@app.route("/default")
def default():
    def go(requests=requests):
        return requests.get(request.args["url"]).text  # expect: http_input

    return go()


@app.route("/imported")
def imported():
    requests = importlib.import_module("requests")
    return requests.get(request.args["url"]).text  # expect: http_input


@app.route("/session")
def session():
    requests = Session()
    return requests.get(request.args["url"]).text  # expect: http_input


@app.route("/client")
def client():
    with httpx.Client() as httpx_client, Session() as requests:
        return requests.get(request.args["url"]).text  # expect: http_input


@app.route("/injected")
def injected():
    def go(requests):
        return requests.get(request.args["url"]).text  # expect: http_input

    return go(r)


@app.route("/alias")
def alias():
    requests = r
    return requests.get(request.args["url"]).text  # expect: http_input


@app.route("/loop")
def loop():
    for requests in [r]:
        return requests.get(request.args["url"]).text  # expect: http_input


@app.route("/each")
def each():
    return [requests.get(request.args["url"]).text for requests in [r]]  # expect: http_input


@app.route("/typed")
def typed():
    def go(requests: types.ModuleType):
        return requests.get(request.args["url"]).text  # expect: http_input

    return go(r)
