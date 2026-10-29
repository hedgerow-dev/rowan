# The field read is set through a ** splat.
from dataclasses import dataclass

import requests
from flask import request


@dataclass
class Cfg8:
    handle: str
    endpoint: str = ""


def go(cfg):
    requests.get(cfg.endpoint)  # expect: http_input


def view():
    h = request.args["u"]
    opts = {"endpoint": h}
    go(Cfg8(handle=h, **opts))
