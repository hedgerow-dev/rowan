"""Objects other than a Django or DRF request that have .data, .body, .headers
or .META attributes are not HTTP input (#41)."""

import os
from email.message import EmailMessage

import requests
from django.http import JsonResponse


class Config:
    data = "ls"
    body = "ls"


def run_config(cfg: Config):
    os.system(cfg.data)
    os.system(cfg.body)


def resend(request: requests.PreparedRequest):
    # A requests object named `request` in a Django module is not the HttpRequest.
    os.system("echo " + request.body)
    os.system("echo " + request.headers["Host"])
    return JsonResponse({})


def forward(msg: EmailMessage, resp: requests.Response):
    os.system("mail " + msg.get_content())
    os.system("echo " + resp.headers["Server"])


class Exporter:
    def post(self, request):
        # Not a DRF view: no rest_framework base class.
        os.system("export " + request.data)
