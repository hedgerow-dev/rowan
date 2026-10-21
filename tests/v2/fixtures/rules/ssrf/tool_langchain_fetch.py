import requests

from langchain_core.tools import tool

session = requests.Session()


@tool
def fetch_page(url: str) -> str:
    """Fetch a web page and return its text."""
    return session.get(url, timeout=10).text  # expect: tool_param


@tool("download")
def download(link: str) -> bytes:
    """Download a file."""
    return requests.get(link, timeout=30).content  # expect: tool_param
