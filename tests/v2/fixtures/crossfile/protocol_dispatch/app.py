from flask import request

from store import Runner


def handler(runner: Runner):
    return runner.run(request.args.get("cmd"))
