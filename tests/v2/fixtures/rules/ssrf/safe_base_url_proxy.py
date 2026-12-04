import httpx
import requests
from fastapi import FastAPI

app = FastAPI()
BASE = "https://api.example.com"
PROXY = "http://proxy.internal:3128"


@app.get("/base")
def base(path: str):
    with httpx.Client(base_url=BASE, headers={"x-q": path}) as client:
        return client.get("/status").text


@app.get("/via")
def via(q: str):
    return requests.get("https://api.example.com/x", params={"q": q}, proxies={"https": PROXY}).text
