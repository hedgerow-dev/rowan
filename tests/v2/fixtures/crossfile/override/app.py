from flask import request

from clients.base import RequestMethods


def handler(manager: RequestMethods):
    manager.send(request.args.get("url"))
