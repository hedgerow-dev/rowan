import requests

# A dict with a "name" is not a tool registration unless it also carries a
# parameter schema, and a `function_tool` from elsewhere is not the SDK's.
from mylib.registry import function_tool

ROUTES = [{"name": "fetch_url", "path": "/fetch"}]


def fetch_url(url: str) -> str:
    return requests.get(url, timeout=5).text


@function_tool
def download(link: str) -> bytes:
    return requests.get(link, timeout=30).content
