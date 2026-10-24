# One override of Step.apply copies the handle into the endpoint.
import requests
from flask import request

from models import Config


class Step:
    def apply(self, cfg):
        return cfg.handle


class Fill(Step):
    def apply(self, cfg):
        cfg.endpoint = cfg.handle


def send(cfg):
    return requests.get(cfg.endpoint)  # expect: http_input


def run(step: Step, name):
    cfg = Config(handle=name, endpoint="")
    step.apply(cfg)
    send(cfg)


def handler():
    run(Step(), request.args.get("name"))
