import requests
from agents import function_tool


@function_tool
def fetch_page(url: str) -> str:
    """Fetch a web page and return its text."""
    return requests.get(url, timeout=10).text  # expect: tool_param


@function_tool(name_override="download")
async def download(link: str) -> bytes:
    """Download a file."""
    return requests.get(link, timeout=30).content  # expect: tool_param
