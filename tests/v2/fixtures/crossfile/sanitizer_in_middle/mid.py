import shlex

from shell import run_it


def relay(x):
    run_it("echo " + shlex.quote(x))
