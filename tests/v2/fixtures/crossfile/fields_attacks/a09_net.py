import requests


def send9(cfg):
    requests.get(cfg.endpoint)  # expect: http_input
