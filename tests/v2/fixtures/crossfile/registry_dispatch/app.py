from flask import request
from formats import load


def import_snapshot():
    return load(request.get_data(), request.args.get("format", "native"))
