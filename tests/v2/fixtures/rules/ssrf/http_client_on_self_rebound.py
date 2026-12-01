"""A client class reading a base URL constant that does not stay fixed: rebound
through `global`, extended with +=, or replaced under a module-level if."""

import os

import requests
from flask import Flask, request

app = Flask(__name__)
DEBUG = os.environ.get("DEBUG")


class Api:
    def __init__(self):
        self.client = requests.Session()

    def by_global(self, path):
        return self.client.get(GLOBAL_BASE + path).text  # expect: http_input

    def by_augassign(self, path):
        return self.client.get(AUG_BASE + path).text  # expect: http_input

    def by_debug(self, path):
        return self.client.get(DEBUG_BASE + path).text  # expect: http_input


@app.route("/base")
def set_base():
    global GLOBAL_BASE
    GLOBAL_BASE = request.args["b"]
    return "ok"


@app.route("/fetch")
def fetch():
    path = request.args["p"]
    return [Api().by_global(path), Api().by_augassign(path), Api().by_debug(path)]


GLOBAL_BASE = "https://api.example.com/"
AUG_BASE = "https://api.example.com/"
AUG_BASE += os.environ.get("API_SUFFIX", "")
DEBUG_BASE = "https://api.example.com/"
if DEBUG:
    DEBUG_BASE = os.environ["DEBUG_BASE"]
