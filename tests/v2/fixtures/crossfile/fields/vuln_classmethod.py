# A classmethod called through its class writes the endpoint.
import requests
from flask import request

from models import Config


class Helper:
    @classmethod
    def fill(cls, cfg):
        cfg.endpoint = cfg.handle


def send(cfg):
    return requests.get(cfg.endpoint)  # expect: http_input


def handler():
    cfg = Config(handle=request.args.get("model"))
    Helper.fill(cfg)
    send(cfg)
