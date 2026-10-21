"""The resolved path is checked against its base before it is opened."""

from pathlib import Path

from flask import Flask, abort, request

app = Flask(__name__)
BASE = Path("/srv/uploads").resolve()


@app.route("/download")
def download():
    target = (BASE / request.args["name"]).resolve()
    if not target.is_relative_to(BASE):
        abort(400)
    return target.read_bytes()


@app.route("/view")
def view():
    target = (BASE / request.args["name"]).resolve()
    target.relative_to(BASE)
    return target.read_text()
