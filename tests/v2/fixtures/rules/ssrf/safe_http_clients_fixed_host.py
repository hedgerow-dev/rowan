import http.client
import urllib.request

import aiohttp
import httplib2
import urllib3
from langchain_core.tools import tool


@tool
def fetch_fixed_urls(item_id: str) -> str:
    """Fetch only fixed hosts with input in the path."""
    urllib.request.urlretrieve(f"https://api.example.com/files/{item_id}")
    urllib3.request("GET", f"https://api.example.com/items/{item_id}")
    pool = urllib3.PoolManager()
    pool.request("GET", f"https://api.example.com/items/{item_id}")
    conn = http.client.HTTPSConnection("api.example.com")
    conn.request("GET", f"/items/{item_id}")
    client = httplib2.Http()
    client.request(f"https://api.example.com/items/{item_id}")
    return "ok"


@tool
async def fetch_aiohttp_fixed(item_id: str) -> str:
    async with aiohttp.request("GET", f"https://api.example.com/items/{item_id}") as resp:
        return await resp.text()


class FixedPoolClient:
    def __init__(self, cache):
        self.pool = urllib3.PoolManager()
        self.cache = cache

    @tool
    def fetch_fixed_pool_and_cache(self, item_id: str) -> bytes:
        p1 = urllib3.HTTPSConnectionPool("api.example.com")
        p1.request("GET", f"/items/{item_id}")
        p2 = urllib3.HTTPConnectionPool("api.example.com")
        p2.request("GET", f"/items/{item_id}")
        self.cache.request("GET", item_id)
        return b"ok"
