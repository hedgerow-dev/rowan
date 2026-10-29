# A descriptor computes endpoint from another field.
import requests
from flask import request


class Fwd:
    def __get__(self, obj, owner):
        return obj.handle


class Cfg1:
    endpoint = Fwd()

    def __init__(self, handle, timeout):
        self.handle = handle
        self.timeout = timeout


def send(cfg):
    requests.get(cfg.endpoint)  # expect: http_input


def view():
    cfg = Cfg1(handle=request.args["u"], timeout=3)
    send(cfg)
