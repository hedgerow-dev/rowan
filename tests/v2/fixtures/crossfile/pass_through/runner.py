import os

from fmt import build_command


def ping(host):
    cmd = build_command(host)
    os.system(cmd)  # expect: http_input
