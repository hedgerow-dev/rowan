import os

from ping import ping


def pong(host, n):
    os.system("ping -c 1 " + host)  # expect: http_input
    ping(host, n)
