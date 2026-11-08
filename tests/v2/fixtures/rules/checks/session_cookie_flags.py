"""Session and token cookies without HttpOnly or Secure (py-session-cookie-flags)."""

from fastapi import FastAPI, Response
from flask import Flask, make_response

app = Flask(__name__)
api = FastAPI()



@app.post("/login")
def login():
    resp = make_response("ok")
    resp.set_cookie("session_id", "abc")  # expect: check
    return resp


@app.post("/remember")
def remember():
    resp = make_response("ok")
    resp.set_cookie("remember_token", "abc", httponly=True)  # expect: check
    return resp


@api.post("/token")
def token(response: Response):
    response.set_cookie(key="access_token", value="abc", secure=True)  # expect: check
    return {"ok": True}


SESSION_COOKIE = "app"


def issue_token(user_id: int) -> str:
    return str(user_id)


@app.post("/ui/login")
def ui_login():
    resp = make_response("ok")
    resp.set_cookie(SESSION_COOKIE, "abc")  # expect: check
    resp.set_cookie("portal", issue_token(1), samesite="Lax")  # expect: check
    return resp
