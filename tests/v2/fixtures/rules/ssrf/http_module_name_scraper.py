"""A module-level requests bound to a call that is not proven non-HTTP: cloudscraper's
scraper is a requests.Session."""

import cloudscraper
from flask import Flask, request

app = Flask(__name__)
requests = cloudscraper.create_scraper()


@app.route("/fetch")
def fetch():
    return requests.get(request.args["url"], timeout=5).text  # expect: http_input
