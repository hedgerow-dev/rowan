from dataclasses import dataclass


@dataclass
class Cfg10:
    handle: str
    endpoint: str = ""


CURRENT = []


def register(cfg):
    CURRENT.append(cfg)


def promote_all():
    for c in CURRENT:
        c.endpoint = c.handle
