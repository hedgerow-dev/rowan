# A call that cannot be resolved may write any field.
import plugin_hooks
import requests
from flask import request

from models import Config


def send(cfg):
    return requests.get(cfg.endpoint)  # expect: http_input


def handler():
    cfg = Config(handle=request.args.get("model"), endpoint="")
    plugin_hooks.prepare(cfg)
    send(cfg)
