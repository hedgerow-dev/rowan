import httpx
from flask import Flask, request

app = Flask(__name__)


class Gateway:
    def __init__(self):
        self.http = httpx.Client(base_url="http://controller.internal:21001")

    def configure(self, url):
        self.http = httpx.Client(base_url=url)  # expect: http_input

    def proxy(self, model):
        addr = self.http.post("/addr", json={"model": model}).json()["address"]
        return self.http.get(addr).text  # expect: http_input


gw = Gateway()


@app.post("/configure")
def configure():
    gw.configure(request.get_json()["controller"])
    return "ok"


@app.post("/chat")
def chat():
    return gw.proxy(request.get_json()["model"])
