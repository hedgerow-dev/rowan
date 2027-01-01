"""Input escaped or cleaned before it goes into HTML."""

import html

import bleach
from django.http import HttpResponse
from django.utils.html import escape as django_escape
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from flask import Flask, request
from markupsafe import Markup, escape

app = Flask(__name__)
api = FastAPI()


@app.get("/hello")
def hello():
    return f"<h1>Hello {html.escape(request.args['name'])}</h1>"


@app.get("/bye")
def bye():
    name = escape(request.args["name"])
    return "<p>Bye " + name + "</p>"


@app.get("/fmt")
def fmt():
    return Markup("<b>{}</b>").format(request.args["x"])


@app.post("/comment")
def comment():
    return Markup(bleach.clean(request.form["comment"]))


def greet(request):
    return HttpResponse("<p>Hello, " + django_escape(request.GET["name"]) + "</p>")


@api.get("/welcome")
def welcome(name: str):
    return HTMLResponse(f"<h1>Welcome {html.escape(name)}</h1>")


@app.get("/page")
def page():
    num = int(request.args["page"])
    rate = float(request.args["rate"])
    return f"<p>Page {num} ({rate})</p>"
