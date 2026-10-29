# A method writes the field read from another field.
from dataclasses import dataclass

import requests
from flask import request


@dataclass
class Cfg7:
    handle: str
    endpoint: str = ""

    def resolve(self):
        self.endpoint = "http://" + self.handle


def go(cfg):
    cfg.resolve()
    requests.get(cfg.endpoint)  # expect: http_input


def view():
    go(Cfg7(handle=request.args["u"]))
