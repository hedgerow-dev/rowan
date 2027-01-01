import logging

import flask
from fastapi import FastAPI
from pydantic import BaseModel

app = flask.Flask(__name__)
api = FastAPI()
logger = logging.getLogger(__name__)


class ProfilePatch(BaseModel):
    bio: str


class User:
    def __init__(self, **kwargs):
        pass


@api.post("/safe-loop")
def safe_loop(payload: ProfilePatch):
    user = User()
    for k, v in payload.model_dump().items():
        setattr(user, k, v)
    return "ok"


@api.post("/safe-unpack")
def safe_unpack(payload: ProfilePatch):
    User(**payload.model_dump())
    return "ok"


@app.post("/safe-field")
def safe_field():
    data = flask.request.get_json()
    user = User()
    settings = object()
    user.name = data.get("name")
    User.objects.filter(role=data.get("role"))
    logger.info("user action", role=data.get("role"))
    for k, v in data.items():
        setattr(settings, k, v)
    return "ok"


class AssetInfoData:
    def __init__(self, **kwargs):
        pass


class PortfolioTradeListResponse:
    def __init__(self, **kwargs):
        pass


class QueryResult:
    def __init__(self, **kwargs):
        pass


@app.post("/safe-dto")
def safe_dto():
    data = flask.request.get_json()
    AssetInfoData(**data)
    PortfolioTradeListResponse(**data)
    QueryResult(**data)
    return "ok"


@app.post("/safe-fixed-keys")
def safe_fixed_keys():
    data = flask.request.get_json()
    params = {"name": data.get("name"), "bio": data.get("bio")}
    User(**params)
    return "ok"
