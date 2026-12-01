import requests
from flask import Flask, request

app = Flask(__name__)


class Client:
    def __init__(self):
        self.http = requests.Session()

    def fetch(self, path):
        return self.http.get(BASE + path).text  # expect: http_input


@app.route("/fetch")
def fetch():
    return Client().fetch(request.args["p"])


@app.route("/cfg")
def cfg():
    fetch.__globals__.update(request.args.to_dict())
    return "ok"


BASE = "https://api.example.com/"
