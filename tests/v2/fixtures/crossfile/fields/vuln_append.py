# A callee changes a field's value in place.
import requests
from flask import request

from models import Config


def add_mirror(cfg):
    cfg.mirrors.append(cfg.handle)


def send(cfg):
    return requests.get(cfg.mirrors[0])  # expect: http_input


def handler():
    cfg = Config(handle=request.args.get("model"))
    add_mirror(cfg)
    send(cfg)
