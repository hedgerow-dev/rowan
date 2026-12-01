import requests
from flask import Flask, request

app = Flask(__name__)
CONTROLLER = "http://controller.internal:21001/addr"


class Gateway:
    def __init__(self):
        self.http = requests.Session()

    def proxy(self, model):
        addr = self.http.post(CONTROLLER, json={"model": model}).json().get("address", model)
        return self.http.get(addr).text  # expect: http_input


@app.post("/chat")
def chat():
    return Gateway().proxy(request.get_json()["model"])
