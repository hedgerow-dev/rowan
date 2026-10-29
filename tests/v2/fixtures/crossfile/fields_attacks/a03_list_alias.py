# The field is written through an alias held in a list.
from dataclasses import dataclass

import requests
from flask import request


@dataclass
class Cfg3:
    handle: str
    endpoint: str = ""


def fix(items):
    items[0].endpoint = items[0].handle


def view():
    cfg = Cfg3(handle=request.args["u"])
    fix([cfg])
    requests.get(cfg.endpoint)  # expect: http_input
