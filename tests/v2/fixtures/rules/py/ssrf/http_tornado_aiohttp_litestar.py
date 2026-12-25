import aiohttp.web
import curl_cffi.requests
import litestar
import tornado.web
import urllib3


class ProxyHandler(tornado.web.RequestHandler):
    def get(self):
        target = self.get_argument("url")
        http = urllib3.PoolManager()
        resp = http.request("GET", target)  # expect: http_input
        self.write(resp.data)

    def post(self):
        target = self.get_body_argument("url")
        resp = urllib3.request("GET", target)  # expect: http_input
        self.write(resp.data)


async def aiohttp_fetch(request: aiohttp.web.Request):
    url = request.query["url"]
    resp = curl_cffi.requests.get(url)  # expect: http_input
    return aiohttp.web.Response(text=resp.text)


async def aiohttp_session_fetch(request: aiohttp.web.Request):
    url = request.match_info["target"]
    async with curl_cffi.requests.AsyncSession() as s:
        resp = await s.get(url)  # expect: http_input
    return aiohttp.web.Response(text=resp.text)


async def litestar_fetch(request: litestar.Request):
    url = request.query_params["url"]
    resp = curl_cffi.requests.Session().get(url)  # expect: http_input
    return resp.text
