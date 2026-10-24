"""Input marked as safe HTML, so templates emit it without escaping, and a
Django HttpResponse, whose default content type is text/html."""

from django.http import HttpResponse
from django.shortcuts import render
from django.utils.safestring import mark_safe
from flask import Flask, render_template, request
from markupsafe import Markup

app = Flask(__name__)


@app.get("/profile")
def profile():
    bio = Markup(request.args["bio"])  # expect: http_input
    return render_template("profile.html", bio=bio)


def signature(request):
    sig = mark_safe(request.POST["signature"])  # expect: http_input
    return render(request, "sig.html", {"sig": sig})


def greet(request):
    name = request.GET.get("name", "")
    return HttpResponse("<p>Hello, " + name + "</p>")  # expect: http_input


def raw(request):
    return HttpResponse(request.GET["html"], content_type="text/html")  # expect: http_input
