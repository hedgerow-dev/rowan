import os

import tornado.web


class RunHandler(tornado.web.RequestHandler):
    def get(self):
        cmd = self.get_argument("cmd")
        os.system(cmd)  # expect: http_input

    def post(self):
        body = self.request.body.decode("utf-8")
        os.system(body)  # expect: http_input
