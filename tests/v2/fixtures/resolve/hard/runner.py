import functools
import subprocess
from typing import Optional


class Base:
    def base_m(self, cmd):
        subprocess.run(cmd, shell=True)

    def over(self, cmd):
        return cmd


class Runner(Base):
    def run(self, cmd):
        subprocess.run(cmd, shell=True)

    def over(self, cmd):
        super().over(cmd)
        subprocess.run(cmd, shell=True)

    @staticmethod
    def st(cmd):
        subprocess.run(cmd, shell=True)

    @classmethod
    def build(cls) -> "Runner":
        return cls()

    def __enter__(self) -> "Runner":
        return self

    def __exit__(self, *a):
        return None


def traced(fn):
    @functools.wraps(fn)
    def inner(*a, **k):
        return fn(*a, **k)
    return inner


def plain_deco(fn):
    def inner(*a, **k):
        return fn(*a, **k)
    return inner


@traced
def run_it(cmd):
    subprocess.run(cmd, shell=True)


@plain_deco
def run_plain(cmd):
    subprocess.run(cmd, shell=True)


def make() -> Runner:
    return Runner()


def make_untyped():
    return Runner()


def maybe() -> Optional[Runner]:
    return Runner()
