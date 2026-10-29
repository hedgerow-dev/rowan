"""Django views read JSON bodies, headers, META and cookies from the
HttpRequest (#41)."""

import json
import os

from django.http import HttpRequest, JsonResponse


def deploy(request):
    payload = json.loads(request.body)
    os.system("deploy " + payload["env"])  # expect: http_input
    return JsonResponse({})


def trace(request):
    os.system("echo " + request.headers["X-Trace"])  # expect: http_input
    return JsonResponse({})


def agent(request):
    os.system("log " + request.META["HTTP_USER_AGENT"])  # expect: http_input
    return JsonResponse({})


def theme(request):
    os.system("set-theme " + request.COOKIES["theme"])  # expect: http_input
    return JsonResponse({})


def typed(req: HttpRequest):
    os.system("echo " + req.body.decode())  # expect: http_input
    return JsonResponse({})
