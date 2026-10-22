from http.server import SimpleHTTPRequestHandler
from urllib.parse import unquote


class UploadHandler(SimpleHTTPRequestHandler):
    def do_DELETE(self):
        os_path = unquote(self.path.lstrip("/"))
        open(os_path, "w").close()  # expect: http_input
