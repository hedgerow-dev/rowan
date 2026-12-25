import http.client
import urllib.request

import aiohttp
import httplib2
import urllib3
from langchain_core.tools import tool


@tool
def fetch_urlretrieve(url: str) -> str:
    """Download a URL with urlretrieve."""
    path, _ = urllib.request.urlretrieve(url)  # expect: tool_param
    return path


@tool
def fetch_urllib3(url: str) -> bytes:
    """Fetch a URL with urllib3."""
    resp = urllib3.request("GET", url)  # expect: tool_param
    http = urllib3.PoolManager()
    http.request("GET", url)  # expect: tool_param
    http.urlopen("GET", url)  # expect: tool_param
    return resp.data


@tool
def fetch_http_client(host: str) -> bytes:
    """Connect to a host with http.client."""
    conn = http.client.HTTPSConnection(host)  # expect: tool_param
    conn.request("GET", "/")
    return conn.getresponse().read()


@tool
async def fetch_aiohttp_request(url: str) -> str:
    """Fetch a URL with aiohttp.request."""
    async with aiohttp.request("GET", url) as resp:  # expect: tool_param
        return await resp.text()


@tool
def fetch_httplib2(url: str) -> bytes:
    """Fetch a URL with httplib2."""
    client = httplib2.Http()
    _, body = client.request(url)  # expect: tool_param
    return body


@tool
def fetch_keyword_ctors(url: str, host: str) -> bytes:
    """Connect using keyword constructor args and inline httplib2."""
    urllib3.ProxyManager(proxy_url=url)  # expect: tool_param
    urllib3.HTTPConnectionPool(host=host)  # expect: tool_param
    http.client.HTTPConnection(host=host)  # expect: tool_param
    _, body = httplib2.Http().request(uri=url)  # expect: tool_param
    return body


class PooledClient:
    def __init__(self):
        self.pool = urllib3.PoolManager()

    @tool
    def fetch_via_self_pool(self, url: str) -> bytes:
        """Fetch a URL using a pool stored on self."""
        return self.pool.request("GET", url).data  # expect: tool_param
