import json


class Config:
    def __init__(self, path):
        self.path = path
        self.headers = {}

    def load(self):
        with open(self.path) as f:
            return json.load(f)


class Downloader(object):
    def save(self, data):
        with open(self.path, "wb") as f:
            f.write(data)
