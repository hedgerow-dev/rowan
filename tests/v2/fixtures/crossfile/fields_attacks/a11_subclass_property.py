# A subclass property computes the field from a tainted one.
import requests
from a11_models import Smart11
from flask import request


def send11(cfg):
    requests.get(cfg.endpoint)  # expect: http_input


def view():
    send11(Smart11(handle=request.args["u"], timeout=1))
