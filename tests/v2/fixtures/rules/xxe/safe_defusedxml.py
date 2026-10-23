"""defusedxml refuses entity declarations, whatever the input."""

import defusedxml.ElementTree as DET
from defusedxml import lxml as dlxml
from defusedxml.minidom import parseString
from flask import Flask, request

app = Flask(__name__)


@app.post("/a")
def a():
    return DET.fromstring(request.data).tag


@app.post("/b")
def b():
    return dlxml.fromstring(request.data).tag


@app.post("/c")
def c():
    return parseString(request.data).documentElement.tagName
