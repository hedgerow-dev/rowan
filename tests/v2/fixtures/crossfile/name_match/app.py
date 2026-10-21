from flask import request

from pkg import run_it


def handler():
    run_it(request.args.get("q"))
