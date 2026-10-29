# dataclasses.replace copies a tainted field into the one read.
import dataclasses
from dataclasses import dataclass

import requests
from flask import request


@dataclass
class Cfg4:
    handle: str
    endpoint: str = ""


def go(cfg):
    requests.get(cfg.endpoint)  # expect: http_input


def view():
    cfg = Cfg4(handle=request.args["u"])
    cfg2 = dataclasses.replace(cfg, endpoint=cfg.handle)
    go(cfg2)
