import os

from aiohttp import web

routes = web.RouteTableDef()


async def handle_annotated(request: web.Request):
    cmd = request.query["cmd"]
    os.system(cmd)  # expect: http_input
    data = await request.json()
    os.system(data["cmd"])  # expect: http_input


class CommandView(web.View):
    async def post(self):
        form = await self.request.post()
        os.system(form["cmd"])  # expect: http_input


@routes.get("/run")
async def run_via_table(req):
    os.system(req.match_info["cmd"])  # expect: http_input
