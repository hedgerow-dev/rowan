"""from_string and Template on objects that are not template engines."""

from string import Template

from colour import Color
from flask import Flask, request
from lxml import html

app = Flask(__name__)


@app.route("/color")
def color():
    return str(Color.from_string(request.args["c"]))


@app.route("/dollar")
def dollar():
    # string.Template substitutes $names and runs no code.
    return Template(request.args["t"]).safe_substitute(name="x")


@app.route("/frag")
def frag():
    return html.fragment_fromstring(request.args["h"]).text_content()
