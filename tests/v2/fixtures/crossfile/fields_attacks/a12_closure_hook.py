# A closure captured earlier writes the field when run later.
from dataclasses import dataclass

import requests
from flask import request


@dataclass
class Cfg12:
    handle: str
    endpoint: str = ""


def make_hook(cfg):
    def hook():
        cfg.endpoint = cfg.handle

    return hook


def send12(cfg):
    requests.get(cfg.endpoint)  # expect: http_input


def view():
    cfg = Cfg12(handle=request.args["u"])
    run = make_hook(cfg)
    run()
    send12(cfg)
