import requests
from langchain_core.tools import tool


@tool
def fetch_doc(slug: str) -> str:
    """Fetch a page of the public documentation site."""
    return requests.get(f"https://docs.example.com/pages/{slug}", timeout=10).text


@tool
def word_count(text: str) -> int:
    """Count the words in a text."""
    return len(text.split())
