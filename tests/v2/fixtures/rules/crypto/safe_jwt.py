"""Tokens decoded with a key and a fixed algorithm list, an unverified header read
only to pick the key, and a token the code made itself."""

import jwt
from flask import Flask, request
from jose import jwt as jose_jwt

app = Flask(__name__)
KEYS = {"k1": "secret-one"}


@app.get("/me")
def me():
    token = request.headers["Authorization"].removeprefix("Bearer ")
    claims = jwt.decode(token, "secret-one", algorithms=["HS256"])
    return {"user": claims["sub"]}


@app.get("/rotated")
def rotated():
    token = request.cookies["session"]
    kid = jwt.get_unverified_header(token)["kid"]
    claims = jwt.decode(token, KEYS[kid], algorithms=["HS256"])
    return {"user": claims["sub"]}


def own_token_expiry() -> int:
    token = jwt.encode({"sub": "probe", "exp": 1}, "secret-one", algorithm="HS256")
    return jwt.decode(token, options={"verify_signature": False})["exp"]


@app.get("/tenant")
def tenant():
    # Multi-tenant: the issuer picks the key set, then the token is verified.
    token = request.headers["Authorization"].removeprefix("Bearer ")
    unverified = jwt.decode(token, options={"verify_signature": False})
    key = KEYS[unverified["tid"]]
    return jwt.decode(token, key, algorithms=["RS256"], issuer=unverified["iss"])


@app.get("/issuer")
def issuer():
    token = request.cookies["id_token"]
    iss = jwt.decode(token, options={"verify_signature": False}).get("iss", "")
    if iss not in KEYS:
        return {"error": "unknown issuer"}
    claims: dict = jwt.decode(token, KEYS[iss], algorithms=["RS256"], issuer=iss)
    return {"user": claims["sub"]}


@app.get("/jose-tenant")
def jose_tenant():
    token = request.cookies["id_token"]
    unverified = jose_jwt.get_unverified_claims(token)
    return jose_jwt.decode(token, KEYS[unverified["tid"]], algorithms=["RS256"])


@app.post("/runner")
def runner():
    token = request.headers["X-Runner-Token"]
    return jwt.decode(
        token, KEYS["k1"], algorithms=["HS256"], options={"verify_signature": True}
    )
