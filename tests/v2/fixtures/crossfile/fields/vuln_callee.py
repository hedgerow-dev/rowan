# A callee of a callee copies the handle into the endpoint.
import requests
from flask import request

from models import Config


def _fill(cfg):
    cfg.endpoint = "https://" + cfg.handle


def normalize(cfg):
    _fill(cfg)


def send(cfg):
    url = cfg.endpoint
    return requests.get(url)  # expect: http_input


def handler():
    cfg = Config(handle=request.args.get("model"), endpoint="")
    normalize(cfg)
    send(cfg)
