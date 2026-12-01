"""requests set to None at module level, then imported on first use through `global`:
the call is the module's."""

from flask import Flask, request

app = Flask(__name__)
requests = None


def _load():
    global requests
    if requests is None:
        import requests


@app.route("/fetch")
def fetch():
    _load()
    return requests.get(request.args["url"], timeout=5).text  # expect: http_input
