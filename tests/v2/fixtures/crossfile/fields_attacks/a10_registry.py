# A module-level registry keeps it and another function writes the field.
import requests
from a10_state import Cfg10, promote_all, register
from flask import request


def send10(cfg):
    requests.get(cfg.endpoint)  # expect: http_input


def view():
    cfg = Cfg10(handle=request.args["u"])
    register(cfg)
    promote_all()
    send10(cfg)
