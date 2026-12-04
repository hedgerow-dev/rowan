"""MCP SDK client transports connect to the URL they are given."""

import mcp.client.sse as sse_mod
from fastapi import FastAPI
from mcp.client.sse import sse_client
from mcp.client.streamable_http import streamable_http_client, streamablehttp_client
from mcp.client.websocket import websocket_client

app = FastAPI()


@app.get("/streamable")
async def streamable(server: str):
    async with streamablehttp_client(server, headers={"x": "1"}) as (r, w, _):  # expect: http_input
        return r


@app.get("/streamable-new")
async def streamable_new(server: str):
    async with streamable_http_client(url=server) as (r, w, _):  # expect: http_input
        return r


@app.get("/sse")
async def sse(server: str):
    async with sse_client(server) as (r, w):  # expect: http_input
        return r


@app.get("/sse-module")
async def sse_module(server: str):
    async with sse_mod.sse_client(server, timeout=5) as (r, w):  # expect: http_input
        return r


@app.get("/ws")
async def ws(server: str):
    async with websocket_client(server) as (r, w):  # expect: http_input
        return r
