import websockets
from fastapi import FastAPI

app = FastAPI()


@app.get("/ws-proxy")
async def ws_proxy(url: str):
    async with websockets.connect(url) as ws:  # expect: http_input
        return await ws.recv()
