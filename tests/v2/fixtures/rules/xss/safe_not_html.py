"""Flask and Django responses that are not HTML, or HTML rendered with
escaping on."""

import json

from django.http import HttpResponse, JsonResponse
from flask import Flask, Response, jsonify, render_template, render_template_string, request

app = Flask(__name__)


@app.get("/api/echo")
def echo():
    return jsonify(q=request.args["q"])


@app.get("/api/dict")
def as_dict():
    return {"q": request.args["q"]}


@app.get("/page")
def page():
    return render_template("page.html", q=request.args["q"])


@app.get("/inline")
def inline():
    return render_template_string("<p>{{ q }}</p>", q=request.args["q"])


@app.get("/inline-var")
def inline_var():
    page = render_template_string("<p>{{ q }}</p>", q=request.args["q"])
    return page


@app.get("/text")
def text():
    return Response(request.args["q"], mimetype="text/plain")


@app.get("/csv")
def csv():
    return Response("id,name\n1," + request.args["name"], content_type="text/csv")


def api_view(request):
    return HttpResponse(json.dumps({"q": request.GET["q"]}), content_type="application/json")


def json_view(request):
    return JsonResponse({"q": request.GET["q"]})

