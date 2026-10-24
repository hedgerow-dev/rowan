# Mixed's __init__ does more than self.x = x, and Config(**body) names no field: the
# objects are followed whole.
import requests
from flask import request

from models import Config, Mixed


def send_mixed(obj):
    return requests.get(obj.endpoint)  # expect: http_input


def send_config(cfg):
    return requests.get(cfg.endpoint)  # expect: http_input


def handler():
    send_mixed(Mixed(handle=request.args.get("model")))
    send_config(Config(**request.get_json()))
