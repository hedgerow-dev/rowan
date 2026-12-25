import os

import litestar
from litestar.di import Provide


def _get_user() -> str:
    return "admin"


async def handle_request(request: litestar.Request):
    data = await request.json()
    os.system(data["cmd"])  # expect: http_input


@litestar.get("/run")
async def run_param(cmd: str):
    os.system(cmd)  # expect: http_input


@litestar.post("/opt")
async def run_optional(cmd: str | None = None):
    os.system(cmd or "")  # expect: http_input


@litestar.get("/dep", dependencies={"current_user": Provide(_get_user)})
async def run_with_dep(current_user: str, cmd: str):
    os.system(current_user)
    os.system(cmd)  # expect: http_input
