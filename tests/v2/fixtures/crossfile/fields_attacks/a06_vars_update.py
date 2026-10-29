# A callee updates the object through vars().
from dataclasses import dataclass

import requests
from flask import request


@dataclass
class Cfg6:
    handle: str
    endpoint: str = ""


def merge(cfg, d):
    vars(cfg).update(d)


def go(cfg):
    requests.get(cfg.endpoint)  # expect: http_input


def view():
    cfg = Cfg6(handle=request.args["u"])
    merge(cfg, {"endpoint": cfg.handle})
    go(cfg)
