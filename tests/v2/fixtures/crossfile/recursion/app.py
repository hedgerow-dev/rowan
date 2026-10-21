from flask import request

from ping import ping


def handler():
    ping(request.args.get("host"), 3)
