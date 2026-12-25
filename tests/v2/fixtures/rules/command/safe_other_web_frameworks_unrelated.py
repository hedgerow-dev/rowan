import os

import aiohttp
import litestar
from sanic.views import HTTPMethodView


class Request:
    query = {"cmd": "ls"}
    args = {"cmd": "ls"}
    params = {"cmd": "ls"}
    json = {"cmd": "ls"}


class RequestHandler:
    def get_argument(self, name):
        return "ls"

    def run(self):
        os.system(self.get_argument("cmd"))


def handle_plain_request(request: Request):
    os.system(request.query["cmd"])
    os.system(request.args["cmd"])
    os.system(request.params["cmd"])
    os.system(request.json["cmd"])


async def fetch_with_client_session(url: str):
    async with aiohttp.ClientSession() as session:
        resp = await session.get(url)
        os.system(resp.headers["x-info"])


@litestar.get("/count")
async def litestar_int_param(count: int):
    os.system(f"echo {count}")


class SanicHelperOnly(HTTPMethodView):
    def __init__(self, opts):
        os.system(opts.args)

    def _helper(self, cfg):
        os.system(cfg.args)
