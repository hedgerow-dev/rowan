import os

from flask import request


class Runner:
    # Only `cmd` reaches the sink, and only `label` gets the request value.
    def run(self, cmd, label):
        print(label)
        os.system(cmd)

    def handler(self):
        self.run("uptime", request.args.get("q"))
