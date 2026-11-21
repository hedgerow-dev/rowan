"""Tokens from the request decoded without checking the signature
(docs/v2/crypto-session.md, py-jwt-unverified)."""

import jwt
from fastapi import FastAPI, Header
from flask import Flask, request
from jose import jwt as jose_jwt

app = Flask(__name__)
api = FastAPI()
KEYS = {"t1": "secret-one"}


@app.get("/me")
def me():
    token = request.headers["Authorization"].removeprefix("Bearer ")
    claims = jwt.decode(token, options={"verify_signature": False})  # expect: http_input
    return {"user": claims["sub"]}


@app.get("/admin")
def admin():
    token = request.cookies.get("session")
    claims = jwt.decode(token, "key", algorithms=["HS256", "none"])  # expect: http_input
    return {"admin": claims.get("admin")}


@app.get("/legacy")
def legacy():
    # PyJWT 1.x
    claims = jwt.decode(request.args["t"], verify=False)  # expect: http_input
    return {"user": claims["sub"]}


@app.get("/jose")
def jose_claims():
    claims = jose_jwt.get_unverified_claims(request.cookies["id_token"])  # expect: http_input
    return {"user": claims["sub"]}


@api.get("/whoami")
def whoami(authorization: str = Header()):
    claims = jose_jwt.decode(
        authorization,  # expect: http_input
        "",
        options={"verify_signature": False},
    )
    return {"user": claims["sub"]}


@app.get("/tenant-none")
def tenant_none():
    token = request.cookies["id_token"]
    tid = jwt.decode(token, options={"verify_signature": False})["tid"]
    return jwt.decode(token, KEYS[tid], algorithms=["RS256", "none"])  # expect: http_input


RUNNER_KEY = ""


@app.post("/runner")
def runner():
    token = request.headers["X-Runner-Token"]
    # verified only once an operator sets a key: until then any token passes
    return jwt.decode(
        token,  # expect: http_input
        RUNNER_KEY or None,
        algorithms=["HS256"],
        options={"verify_signature": bool(RUNNER_KEY)},
    )
