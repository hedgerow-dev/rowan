import requests
from flask import Flask, request

app = Flask(__name__)


class Api:
    def lookup(self, model):
        hosts = []
        hosts.append(model)
        return requests.post(hosts[0], json={"model": model}).json()["address"]  # expect: http_input


@app.post("/chat")
def chat():
    model = request.get_json()["model"]
    addr = Api().lookup(model)
    return requests.get(addr).text
