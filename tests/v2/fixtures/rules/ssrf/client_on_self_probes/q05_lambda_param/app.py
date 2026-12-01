import requests
from flask import Flask, request

app = Flask(__name__)


class Client:
    http = requests.Session()

    def fetch(self, path, url):
        go = lambda BASE: self.http.get(BASE + path).text  # expect: http_input
        return go(url)


@app.route("/fetch")
def fetch():
    return Client().fetch(request.args["p"], request.args["u"])


BASE = "https://api.example.com/"
