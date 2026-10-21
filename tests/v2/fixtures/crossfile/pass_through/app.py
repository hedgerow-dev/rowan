from flask import request

from runner import ping


def handler():
    return ping(request.args.get("host"))
