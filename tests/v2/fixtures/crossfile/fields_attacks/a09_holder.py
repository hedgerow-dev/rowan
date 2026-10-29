# Another object holding it writes the field (across files).
from a09_models import Cfg9, Holder9
from a09_net import send9
from flask import request


def view():
    cfg = Cfg9(handle=request.args["u"])
    h = Holder9(cfg)
    h.promote()
    send9(cfg)
