import requests
from flask import Flask, request

app = Flask(__name__)
CONTROLLER = "http://controller.internal:21001/addr"


class Api:
    def __init__(self):
        self.client = requests.Session()

    def lookup(self, model):
        return self.client.post(CONTROLLER, json={"model": model}).json().get("address", model)


@app.post("/chat")
def chat():
    model = request.get_json()["model"]
    addr = Api().lookup(model)
    return requests.get(addr).text  # expect: http_input
