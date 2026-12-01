import requests
from flask import Flask, request

app = Flask(__name__)


class Client:
    def __init__(self):
        self.http = requests.Session()

    def fetch(self, path, base):
        return self.http.get(base + path).text  # expect: http_input


@app.route("/fetch")
def fetch():
    return Client().fetch(request.args["p"], request.args["base"])


base = "https://api.example.com/"
