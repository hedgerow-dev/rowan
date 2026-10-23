from flask import request

from client import Client


def handler(c: Client):
    return c.request(request.args.get("url"))
