"""A class attribute URL template that does not fix the host: one reassigned after the
class sets it (in a function, or on an instance), one whose %s is the host, one a
subclass replaces with a property, a pydantic field, one on a class that sets
attributes by a computed name, and `self.NAME` in a class that does not set NAME."""

import requests
from flask import Flask, request
from pydantic import BaseModel

app = Flask(__name__)


class Mirror:
    MIRROR_TEMPLATE = "https://mirror.example.com/pkg/%s"
    TENANT_TEMPLATE = "https://%s.example.com/api/status"

    def __init__(self, base):
        self.API_BASE = base


class Api:
    API_BASE = "https://api.example.com/"


def configure(url):
    Mirror.MIRROR_TEMPLATE = url


@app.route("/mirror")
def mirror():
    return requests.get(Mirror.MIRROR_TEMPLATE % request.args["pkg"]).text  # expect: http_input


@app.route("/tenant")
def tenant():
    return requests.get(Mirror.TENANT_TEMPLATE % request.args["t"]).json()  # expect: http_input


@app.route("/api")
def api():
    return requests.get(Api.API_BASE + request.args["path"]).json()  # expect: http_input


class Docs:
    DOCS_BASE = "https://docs.example.com/"

    def page(self):
        return requests.get(self.DOCS_BASE + request.args["p"]).text  # expect: http_input


class MirrorDocs(Docs):
    @property
    def DOCS_BASE(self):
        return request.args["base"]


class Hook(BaseModel):
    HOOK_BASE = "https://hooks.example.com/"

    def send(self):
        return requests.post(self.HOOK_BASE + request.args["p"]).text  # expect: http_input


class Settings:
    SETTINGS_BASE = "https://settings.example.com/"

    def __init__(self, **kwargs):
        for key, value in kwargs.items():
            setattr(self, key, value)

    def fetch(self):
        return requests.get(self.SETTINGS_BASE + request.args["p"]).text  # expect: http_input


class Jobs:
    JOBS_BASE = "https://jobs.example.com/"


class Worker:
    # Not a Jobs: its JOBS_BASE comes from elsewhere, maybe a base class not scanned.
    def run(self):
        return requests.get(self.JOBS_BASE + request.args["p"]).text  # expect: http_input


class Profile:
    PROFILE_BASE = "https://profiles.example.com/"

    def __init__(self, **kwargs):
        vars(self).update(kwargs)

    def fetch(self):
        return requests.get(self.PROFILE_BASE + request.args["p"]).text  # expect: http_input


class Frozen:
    FROZEN_BASE = "https://frozen.example.com/"

    def __init__(self, key, value):
        object.__setattr__(self, key, value)

    def fetch(self):
        return requests.get(self.FROZEN_BASE + request.args["p"]).text  # expect: http_input


class Splat:
    SPLAT_BASE = "https://splat.example.com/"

    def __init__(self, *args):
        setattr(self, *args)  # the name is not known

    def fetch(self):
        return requests.get(self.SPLAT_BASE + request.args["p"]).text  # expect: http_input


class Tenant:
    TENANT_BASE = "https://api.example.com/"

    def get(self, path):
        return requests.get(self.TENANT_BASE + path, timeout=5).text  # expect: http_input


@app.route("/runtime")
def runtime():
    # a per-tenant subclass whose TENANT_BASE comes from the request
    api = type("UserApi", (Tenant,), {"TENANT_BASE": request.args["base"]})()
    return api.get(request.args["p"])
