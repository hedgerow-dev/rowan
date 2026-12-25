import os

import falcon
import falcon.asgi


class SyncResource:
    def on_get(self, req: falcon.Request, resp):
        cmd = req.get_param("cmd")
        os.system(cmd)  # expect: http_input


class AsyncResource:
    async def on_post(self, req: falcon.asgi.Request, resp):
        data = await req.get_media()
        os.system(data["cmd"])  # expect: http_input
