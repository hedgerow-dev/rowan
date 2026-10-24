# The object reaches the sink through a closure variable.
import requests
from flask import request

from models import Config


def send(cfg):
    return requests.get(cfg.endpoint)  # expect: http_input


def run(cfg):
    def inner():
        send(cfg)

    inner()


def handler():
    run(Config(endpoint=request.args.get("e")))
