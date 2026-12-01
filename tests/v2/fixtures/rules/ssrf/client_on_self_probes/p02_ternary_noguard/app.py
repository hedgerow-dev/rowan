import requests
from flask import Flask, request

app = Flask(__name__)
CONTROLLER = "http://controller.internal:21001/addr"


class Api:
    def __init__(self):
        self.client = requests.Session()

    def lookup(self, model, direct):
        return model if direct else self.client.post(CONTROLLER, json={"model": model}).json()["address"]


@app.post("/chat")
def chat():
    body = request.get_json()
    model = body["model"]
    addr = Api().lookup(model, body.get("direct"))
    return requests.get(addr).text  # expect: http_input
