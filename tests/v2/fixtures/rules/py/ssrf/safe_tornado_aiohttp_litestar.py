import aiohttp.web
import curl_cffi.requests
import litestar
import tornado.web
import urllib3


class ProxyHandler(tornado.web.RequestHandler):
    def get(self):
        item_id = self.get_argument("id")
        http = urllib3.PoolManager()
        resp = http.request("GET", f"https://api.example.com/items/{item_id}")
        self.write(resp.data)

    def post(self):
        resp = urllib3.request("GET", "https://api.example.com/health")
        self.write(resp.data)


async def aiohttp_fetch(request: aiohttp.web.Request):
    slug = request.query["slug"]
    resp = curl_cffi.requests.get(f"https://api.example.com/docs/{slug}")
    return aiohttp.web.Response(text=resp.text)


async def litestar_fetch(request: litestar.Request):
    page = request.query_params["page"]
    resp = curl_cffi.requests.Session().get("https://api.example.com/pages/" + page)
    return resp.text
