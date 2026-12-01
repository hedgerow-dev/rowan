"""Addresses that come back from a client method and may be the user's own input:
the method is defined twice, overridden in a subclass, returns through a helper,
is reached through an alias, or the instance was built from the input."""

import requests
from flask import Flask, request

app = Flask(__name__)
CONTROLLER = "http://controller.internal:21001/addr"


def echo(value):
    return value


class Twice:
    def __init__(self):
        self.client = requests.Session()

    def lookup(self, model):
        return self.client.post(CONTROLLER, json={"model": model})

    def lookup(self, model):  # noqa: F811
        return model


class Base:
    def __init__(self):
        self.client = requests.Session()

    def lookup(self, model):
        return self.client.post(CONTROLLER, json={"model": model})


class Sub(Base):
    def lookup(self, model):
        return model


class Helper:
    def __init__(self):
        self.client = requests.Session()

    def lookup(self, model):
        if model.startswith("http"):
            return echo(model)
        return self.client.post(CONTROLLER, json={"model": model})


class Echoer:
    def lookup(self, model):
        return model


class FromInput:
    def __init__(self, controller):
        self.client = requests.Session()
        self.controller = controller

    def lookup(self, model):
        return self.client.post(self.controller, json={"model": model})


@app.post("/chat")
def chat():
    model = request.get_json()["model"]
    a = Twice().lookup(model)
    requests.get(a)  # expect: http_input
    b = Sub().lookup(model)
    requests.get(b)  # expect: http_input
    c = Helper().lookup(model)
    requests.get(c)  # expect: http_input
    f = Echoer().lookup
    d = f(model)
    requests.get(d)  # expect: http_input
    e = FromInput(request.get_json()["controller"]).lookup(model)
    requests.get(e)  # expect: http_input
    return "ok"
