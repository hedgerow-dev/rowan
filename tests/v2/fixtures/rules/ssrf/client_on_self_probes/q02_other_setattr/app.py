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


BASE = "https://api.example.com/"
