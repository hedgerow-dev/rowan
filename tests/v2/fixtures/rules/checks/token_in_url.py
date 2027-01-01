"""Credentials read from the query string (py-token-in-url)."""

from fastapi import FastAPI, Query
from flask import Flask, request

app = Flask(__name__)
api = FastAPI()


@app.get("/export")
def export():
    key = request.args.get("api_key")  # expect: check
    return {"ok": key is not None}


@app.get("/feed")
def feed():
    return {"ok": bool(request.args["access_token"])}  # expect: check


@api.get("/items")
def items(access_token: str = Query(...)):  # expect: check
    if not access_token:
        return {"ok": False}
    return {"ok": access_token != ""}


@app.get("/stream")
def stream():
    hdr = request.headers.get("Authorization")
    tok = request.args.get("token")  # expect: check
    return {"ok": bool(hdr or tok)}


@api.get("/async-stream")
async def async_stream(request):
    hdr = request.headers.get("authorization")
    tok = request.query_params.get("token")  # expect: check
    return {"ok": bool(hdr or tok)}


@api.get("/sess")
async def sess(request):
    tok = request.query_params.get("session_token")  # expect: check
    return {"ok": bool(tok)}
