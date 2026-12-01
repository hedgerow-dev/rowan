"""API client classes that build their HTTP client once and send from a method:
in __init__, as a class attribute, or in a base class."""

import httpx
import requests
from flask import Flask, request

app = Flask(__name__)


class Api:
    def __init__(self):
        self.client = requests.Session()

    def fetch(self, upstream):
        return self.client.post(upstream, timeout=30).text  # expect: http_input


class Shared:
    client = httpx.Client(timeout=10)

    def fetch(self, upstream):
        return self.client.get(upstream).text  # expect: http_input


class AsyncApi:
    def __init__(self, timeout: float):
        self.session = httpx.AsyncClient(timeout=timeout)

    async def fetch(self, upstream):
        resp = await self.session.request("GET", upstream)  # expect: http_input
        return resp.text


class Child(Api):
    def fetch_json(self, upstream):
        return self.client.get(url=upstream).json()  # expect: http_input


@app.post("/proxy")
async def proxy():
    upstream = request.get_json()["upstream"]
    a = Api().fetch(upstream)
    b = Shared().fetch(upstream)
    c = await AsyncApi(5.0).fetch(upstream)
    d = Child().fetch_json(upstream)
    return [a, b, c, d]
