from dataclasses import dataclass


@dataclass
class Cfg9:
    handle: str
    endpoint: str = ""


class Holder9:
    def __init__(self, cfg):
        self.cfg = cfg

    def promote(self):
        self.cfg.endpoint = self.cfg.handle
