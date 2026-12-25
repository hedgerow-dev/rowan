import os

from sanic import Sanic, Request
from sanic.views import HTTPMethodView

app = Sanic("demo")


async def handle_annotated(request: Request):
    os.system(request.args.get("cmd"))  # expect: http_input


@app.post("/run")
async def run_route(req):
    os.system(req.json["cmd"])  # expect: http_input


class RunView(HTTPMethodView):
    async def post(self, req):
        os.system(req.form["cmd"])  # expect: http_input
