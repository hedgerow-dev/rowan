import os

from flask import request

from fmt import fixed_command, quoted_command


def handler():
    host = request.args.get("host")
    os.system(fixed_command(host))
    os.system(quoted_command(host))
