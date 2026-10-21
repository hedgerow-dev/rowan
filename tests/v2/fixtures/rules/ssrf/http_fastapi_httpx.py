import httpx
from fastapi import FastAPI, Request

app = FastAPI()


@app.get("/fetch")
async def fetch(url: str):
    async with httpx.AsyncClient() as client:
        resp = await client.get(url)  # expect: http_input
    return resp.text


@app.post("/proxy")
async def proxy(request: Request):
    body = await request.json()
    return httpx.post(body["endpoint"], json=body["payload"]).json()  # expect: http_input


@app.get("/feed")
def feed(source: str):
    with httpx.Client(timeout=10) as http:
        return http.request("GET", source).text  # expect: http_input
