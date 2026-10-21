from flask import request

from mid import relay


def handler():
    relay(request.args.get("q"))
