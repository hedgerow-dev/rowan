# Validators that set the endpoint from the handle: a before-validator returning a new
# dict, and functional validators in the annotation, written out or through an alias.
from typing import Annotated

import requests
from flask import request
from pydantic import AfterValidator, BaseModel, ValidationInfo, model_validator


def from_handle(value, info: ValidationInfo):
    return info.data["handle"]


Endpoint = Annotated[str, AfterValidator(from_handle)]


class Built(BaseModel):
    handle: str = ""
    endpoint: str = ""

    @model_validator(mode="before")
    @classmethod
    def fill(cls, data):
        return {"handle": data.get("handle"), "endpoint": data.get("handle")}


class Checked(BaseModel):
    handle: str = ""
    endpoint: Annotated[str, AfterValidator(from_handle)] = ""


class Aliased(BaseModel):
    handle: str = ""
    endpoint: Endpoint = ""


def send_built(obj):
    return requests.get(obj.endpoint)  # expect: http_input


def send_checked(obj):
    return requests.get(obj.endpoint)  # expect: http_input


def send_aliased(obj):
    return requests.get(obj.endpoint)  # expect: http_input


def handler():
    send_built(Built(handle=request.args.get("h")))
    send_checked(Checked(handle=request.args.get("h"), endpoint="x"))
    send_aliased(Aliased(handle=request.args.get("h"), endpoint="x"))
