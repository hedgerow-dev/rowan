from flask import request

from store import Runner, Step


def handler(runner: Runner):
    return runner.run(request.args.get("cmd"))


def other(step: Step):
    return step.execute(request.args.get("v"))
