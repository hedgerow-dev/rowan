import ipaddress

import aiohttp
import httpx
import requests
import urllib.request
import urllib3


def validate_url(url: str) -> None:
    if not url.startswith("https://"):
        raise ValueError("bad scheme")


def fetch_requests_default(url: str):
    validate_url(url)
    return requests.get(url)  # expect: check


def fetch_requests_head_explicit(url: str):
    validate_url(url)
    return requests.head(url, allow_redirects=True)  # expect: check


def fetch_requests_session(url: str):
    validate_url(url)
    with requests.Session() as sess:
        return sess.get(url)  # expect: check


async def fetch_aiohttp(url: str):
    validate_url(url)
    async with aiohttp.ClientSession() as session:
        async with session.get(url) as resp:  # expect: check
            return await resp.text()


def fetch_httpx_explicit(url: str):
    validate_url(url)
    return httpx.get(url, follow_redirects=True)  # expect: check


async def fetch_httpx_client(url: str):
    validate_url(url)
    async with httpx.AsyncClient(follow_redirects=True) as client:
        return await client.get(url)  # expect: check


def fetch_urllib(url: str):
    validate_url(url)
    return urllib.request.urlopen(url)  # expect: check


def fetch_urllib3(url: str):
    validate_url(url)
    pool = urllib3.PoolManager()
    return pool.request("GET", url)  # expect: check


def fetch_inline_ip_check(url: str, ip_str: str):
    addr = ipaddress.ip_address(ip_str)
    if addr.is_private:
        raise ValueError("private ip")
    return requests.get(url)  # expect: check


def fetch_if_not_is_safe(url: str):
    if not is_safe_url(url):
        raise ValueError("blocked")
    return requests.get(url)  # expect: check


def fetch_assert_is_safe(url: str):
    assert is_safe_url(url)
    return requests.get(url)  # expect: check


def fetch_urllib_request_obj(url: str):
    validate_url(url)
    return urllib.request.urlopen(urllib.request.Request(url))  # expect: check


def fetch_urllib3_retries_one(url: str):
    validate_url(url)
    pool = urllib3.PoolManager()
    return pool.request("GET", url, retries=1)  # expect: check
