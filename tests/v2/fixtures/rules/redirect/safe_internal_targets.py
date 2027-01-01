"""Targets the app builds: router URLs, constant path or host prefixes."""

from urllib.parse import urlencode

from django.shortcuts import redirect as django_redirect
from django.urls import reverse
from flask import Flask, redirect, request, url_for

app = Flask(__name__)
DOCS = "https://docs.example.com/"


@app.get("/a")
def a():
    return redirect(url_for("profile", user=request.args["user"]))


@app.get("/b")
def b():
    return redirect("/orders/" + request.args["id"])


@app.get("/c")
def c():
    return redirect(f"/search?q={request.args['q']}")


@app.get("/d")
def d():
    return redirect(DOCS + request.args["page"])


@app.get("/e")
def e():
    return redirect(request.path)


def f(request):
    return django_redirect(reverse("order-detail", args=[request.GET["id"]]))


@app.get("/g")
def g():
    return redirect("/teams/{}".format(request.args["team"]))


@app.get("/h")
def h():
    query = urlencode({"error": request.args["error"]})
    return redirect(str(url_for("login")) + "?" + query)


def i(request):
    return django_redirect(f"{reverse('order-detail')}?{urlencode({'id': request.GET['id']})}")


def j(request):
    return django_redirect(str(reverse("order-detail")) + "?" + urlencode({"id": request.GET["id"]}))


@app.get("/k")
def k():
    frontend_url = "https://app.example.com"
    if request.args.get("alt"):
        frontend_url = "https://alt.example.com"
    return redirect(f"{frontend_url}/login?next={request.args['next']}")


@app.get("/l")
def l():
    frontend_url = "https://app.example.com"
    if request.args.get("alt"):
        frontend_url = "https://alt.example.com"
    return redirect(frontend_url + "?next=" + request.args["next"])
