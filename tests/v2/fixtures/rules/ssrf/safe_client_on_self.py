"""Clients held on self that do not send input-chosen URLs: a fixed URL, an
attribute named client that is a queue, not an HTTP client, and a subclass that
binds a queue over its base class's HTTP client."""

from queue import Queue

import requests
from flask import Flask, request

app = Flask(__name__)


class Api:
    def __init__(self):
        self.client = requests.Session()

    def fetch(self, body):
        return self.client.post("https://api.example.com/v1/complete", json=body).text


class Jobs:
    def __init__(self):
        self.client = Queue()

    def enqueue(self, url):
        self.client.put(url)
        return self.client.get(url)


class Worker(Jobs):
    def again(self, url):
        return self.client.get(url)


class Base:
    def __init__(self):
        self.client = requests.Session()


class Tasks(Base):
    def __init__(self):
        super().__init__()
        self.client = Queue()

    def take(self, key):
        return self.client.get(key)


@app.post("/complete")
def complete():
    body = request.get_json()
    Jobs().enqueue(body["url"])
    Worker().again(body["url"])
    Tasks().take(body["block"])
    return Api().fetch(body)
