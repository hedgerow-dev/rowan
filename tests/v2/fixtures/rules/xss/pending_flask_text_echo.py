"""Flask serves a str returned from a view as text/html, so echoing input with
no markup around it is still XSS. Not reported: without an HTML tag or an
HTML content type the body cannot be told apart from plain-text messages."""

from flask import Flask, request

app = Flask(__name__)


@app.get("/plain")
def plain():
    return "Deleted " + request.args["name"]  # expect: http_input
