"""MCP transports to a fixed server, with input only in headers or the path."""

from fastapi import FastAPI
from mcp.client.sse import sse_client
from mcp.client.streamable_http import streamablehttp_client

app = FastAPI()

SERVER = "https://mcp.example.com/mcp"


@app.get("/fixed")
async def fixed(token: str):
    async with streamablehttp_client(SERVER, headers={"Authorization": token}) as (r, w, _):
        return r


@app.get("/tenant")
async def tenant(name: str):
    async with sse_client("https://mcp.example.com/sse/" + name) as (r, w):
        return r
