# No override of Step.apply writes the endpoint.
import requests
from flask import request

from models import Config


class Step:
    def apply(self, cfg):
        return cfg.handle


class Upper(Step):
    def apply(self, cfg):
        cfg.handle = cfg.handle.upper()


def send(cfg):
    return requests.get(cfg.endpoint)


def run(step: Step, name):
    cfg = Config(handle=name, endpoint="")
    step.apply(cfg)
    send(cfg)


def handler():
    run(Upper(), request.args.get("name"))
