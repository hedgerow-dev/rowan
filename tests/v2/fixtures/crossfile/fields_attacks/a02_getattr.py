# __getattr__ answers any field from a tainted one.
import requests
from flask import request


class Cfg2:
    def __init__(self, raw, timeout):
        self.raw = raw
        self.timeout = timeout

    def __getattr__(self, name):
        return self.raw


def send(cfg):
    requests.get(cfg.endpoint)  # expect: http_input


def view():
    send(Cfg2(raw=request.args["u"], timeout=3))
