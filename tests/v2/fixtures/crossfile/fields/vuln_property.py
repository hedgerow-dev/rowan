# url is a property computed from the handle, so writing the handle changes it.
import requests
from flask import request

from models import Config


def blank():
    return Config()


def send(cfg):
    return requests.get(cfg.url)  # expect: http_input


def run(name):
    cfg = blank()
    cfg.handle = name
    send(cfg)


def handler():
    run(request.args.get("name"))
