import http.server
import os
import urllib.parse

ROOT = "/srv/www"


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        query = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        name = query.get("file", [""])[0]
        with open(os.path.join(ROOT, name), "rb") as f:  # expect: http_input
            self.wfile.write(f.read())

    def do_PUT(self):
        target = self.headers.get("X-Target")
        size = int(self.headers["Content-Length"])
        with open(target, "wb") as f:  # expect: http_input
            f.write(self.rfile.read(size))
