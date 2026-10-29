# Control: the field read is set to a constant and nothing writes it. No finding.
# Its field name is one no class here computes (a01 and a11 make "endpoint" one).
from dataclasses import dataclass

import requests
from flask import request


@dataclass
class Cfg0:
    handle: str
    address: str = ""


def go0(cfg):
    requests.get(cfg.address)


def view():
    go0(Cfg0(handle=request.args["u"], address=""))
