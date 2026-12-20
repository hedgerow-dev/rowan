import httpx
import requests
from fastapi import FastAPI

app = FastAPI()


@app.get("/base")
def base(target: str):
    with httpx.Client(base_url=target) as client:  # expect: http_input
        return client.get("/status").text


@app.get("/abase")
async def abase(target: str):
    async with httpx.AsyncClient(base_url=target) as client:  # expect: http_input
        return (await client.get("/status")).text


@app.get("/via")
def via(p: str):
    with httpx.Client(proxy=p) as client:  # expect: http_input
        return client.get("https://api.example.com/x").text


@app.get("/via-old")
def via_old(p: str):
    return httpx.Client(proxies=p).get("https://api.example.com/x").text  # expect: http_input


@app.get("/req-proxy")
def req_proxy(p: str):
    return requests.get("https://api.example.com/x", proxies={"https": p}).text  # expect: http_input
