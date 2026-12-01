"""Host checks that let another host through: a prefix without the / after the host, a
substring, a suffix, and an exact check whose result does not stop the fetch."""

import urllib.request
from urllib.parse import urlparse

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("docs")


def has_docs_prefix(uri: str) -> bool:
    return uri.startswith("https://docs.example.com")


def names_docs_host(uri: str) -> bool:
    return "docs.example.com" in uri


def ends_with_docs_host(uri: str) -> bool:
    return urlparse(uri).hostname.endswith("docs.example.com")


def is_exact_docs_url(uri: str) -> bool:
    return urlparse(uri).netloc == "docs.example.com"


@mcp.tool()
def read_by_prefix(uri: str) -> str:
    """Read a docs page."""
    if not has_docs_prefix(uri):
        return "no"
    return urllib.request.urlopen(uri).read().decode()  # expect: tool_param


@mcp.tool()
def read_by_substring(uri: str) -> str:
    """Read a docs page."""
    if not names_docs_host(uri):
        return "no"
    return urllib.request.urlopen(uri).read().decode()  # expect: tool_param


@mcp.tool()
def read_by_suffix(uri: str) -> str:
    """Read a docs page."""
    if not ends_with_docs_host(uri):
        return "no"
    return urllib.request.urlopen(uri).read().decode()  # expect: tool_param


@mcp.tool()
def read_unchecked(uri: str) -> str:
    """Read a docs page."""
    ok = is_exact_docs_url(uri)
    print("docs URL" if ok else "other URL")
    return urllib.request.urlopen(uri).read().decode()  # expect: tool_param
