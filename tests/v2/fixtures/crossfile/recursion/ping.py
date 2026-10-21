from pong import pong


def ping(host, n):
    if n > 0:
        pong(host, n - 1)
