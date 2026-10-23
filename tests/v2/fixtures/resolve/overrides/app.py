from base import Fetcher, Lone
from impl import ShellFetcher


def use(f: Fetcher, u):
    return f.fetch(u)


def use_shell(s: ShellFetcher, u):
    return s.fetch(u)


def explicit(s: ShellFetcher, u):
    return Fetcher.fetch(s, u)


def lone(x: Lone, u):
    return x.run(u)
