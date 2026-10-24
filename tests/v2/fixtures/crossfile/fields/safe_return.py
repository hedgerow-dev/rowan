# The letta shape: a config built from a handle, returned through two calls, read for
# its endpoint, which is always "". Other fields are written on the way.
import requests
from flask import request

from models import Config, Target


def lookup(handle):
    return Config(handle=handle, endpoint="")


def load(handle, note):
    cfg = lookup(handle)
    cfg.handle = note.strip()
    setattr(cfg, "handle", cfg.handle.lower())
    return cfg


def describe(cfg: Config):
    return cfg.handle.upper() if cfg.endpoint.startswith("https:") else ""


def secure(cfg: Config) -> bool:
    return cfg.endpoint and cfg.endpoint.startswith("https:")


def send(cfg):
    url = cfg.endpoint or "https://default.example/"
    return requests.get(url)


def fetch(target):
    return requests.get(target.address)


def handler():
    cfg = load(request.args.get("model"), request.args.get("note"))
    describe(cfg=cfg)
    secure(cfg)
    send(cfg)
    fetch(Target(name=request.args.get("name")))
