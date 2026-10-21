import os

from flask import request


def run_it(cmd):
    os.system(cmd)  # expect: http_input


class Runner:
    def run(self, label, cmd):
        os.system(cmd)  # expect: http_input

    def handler(self):
        self.run("job", request.args.get("q"))


def handler():
    run_it(request.args.get("q"))
