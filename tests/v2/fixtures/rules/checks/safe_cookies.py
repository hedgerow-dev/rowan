"""Session cookies with both flags, flags from settings, and cookies that are not a
session or token."""

from fastapi import FastAPI, Response
from flask import Flask, make_response

app = Flask(__name__)
api = FastAPI()
SECURE = True



@app.post("/login")
def login():
    resp = make_response("ok")
    resp.set_cookie("session_id", "abc", httponly=True, secure=True, samesite="Lax")
    return resp


@api.post("/token")
def token(response: Response):
    response.set_cookie(key="access_token", value="abc", secure=SECURE, httponly=True)
    return {"ok": True}


@app.get("/theme")
def theme():
    resp = make_response("ok")
    resp.set_cookie("theme", "dark")
    resp.set_cookie("lang", "nl")
    return resp


@app.get("/form")
def form():
    # Double-submit CSRF: the page's script reads this cookie, so it cannot be HttpOnly.
    resp = make_response("ok")
    resp.set_cookie("csrf_token", "abc", secure=True)
    return resp


def test_login_cookie(client):
    client.set_cookie("localhost", "session", "abc")
