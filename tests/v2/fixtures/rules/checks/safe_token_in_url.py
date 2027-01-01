"""One-time values made for a URL, and credentials read from headers."""

from fastapi import FastAPI, Header, Query
from flask import Flask, request

app = Flask(__name__)
api = FastAPI()


@app.get("/reset")
def reset():
    return {"token": request.args.get("token"), "code": request.args.get("code")}


@app.get("/export")
def export():
    return {"ok": request.headers.get("X-Api-Key") is not None}


@api.get("/items")
def items(access_token: str = Header(...), page: int = 1):
    return {"ok": access_token != "", "page": page}


@api.get("/sse")
async def sse(request, session_id: str = Query(default="")):
    corr = request.query_params.get("session_id")
    return {"ok": bool(corr or session_id)}
