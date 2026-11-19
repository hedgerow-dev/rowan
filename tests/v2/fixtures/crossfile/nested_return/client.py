from flask import request


def _read_query():
    return request.args.get("q", "")


def read_query():
    return _read_query()
