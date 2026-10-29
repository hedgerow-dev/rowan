# pydantic model_copy(update=...) sets the field read from a tainted one.
import requests
from flask import request
from pydantic import BaseModel


class Cfg5(BaseModel):
    handle: str
    endpoint: str = ""


def go(cfg):
    requests.get(cfg.endpoint)  # expect: http_input


def view():
    cfg = Cfg5(handle=request.args["u"])
    go(cfg.model_copy(update={"endpoint": cfg.handle}))
