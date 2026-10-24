# setattr with a name that is not a literal may write any field.
import requests
from flask import request

from models import Config


def apply(cfg, key):
    setattr(cfg, key, cfg.handle)


def send(cfg):
    return requests.get(cfg.endpoint)  # expect: http_input


def handler():
    cfg = Config(handle=request.args.get("model"), endpoint="")
    apply(cfg, "endpoint")
    send(cfg)
