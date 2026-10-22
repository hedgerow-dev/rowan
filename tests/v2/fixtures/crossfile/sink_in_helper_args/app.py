import os

from flask import request

from audit import record


def handler():
    host = request.args["host"]
    # The sink sits inside the arguments of a call into repo code.
    record(os.system("ping -c 1 " + host))  # expect: http_input
