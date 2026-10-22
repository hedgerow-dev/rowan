import os

import requests
from langchain_core.tools import tool


@tool
def fetch_doc(slug: str) -> str:
    """Fetch a page of the public documentation site."""
    return requests.get(f"https://docs.example.com/pages/{slug}", timeout=10).text


@tool
def run_shell(command: str) -> str:
    """Run a shell command and return its output."""
    return os.popen(command).read()  # expect: http_input
