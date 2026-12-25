import ipaddress

import aiohttp
import httpx
import requests
import urllib3


def validate_url(url: str) -> None:
    if not url.startswith("https://"):
        raise ValueError("bad scheme")


def safe_requests_disabled(url: str):
    validate_url(url)
    return requests.get(url, allow_redirects=False)


def safe_requests_head_default(url: str):
    validate_url(url)
    return requests.head(url)


def safe_requests_session_max_redirects(url: str):
    validate_url(url)
    sess = requests.Session()
    sess.max_redirects = 0
    return sess.get(url)


async def safe_aiohttp_disabled(url: str):
    validate_url(url)
    async with aiohttp.ClientSession() as session:
        async with session.get(url, allow_redirects=False) as resp:
            return await resp.text()


def safe_httpx_default(url: str):
    validate_url(url)
    return httpx.get(url)


async def safe_httpx_client_default(url: str):
    validate_url(url)
    async with httpx.AsyncClient() as client:
        return await client.get(url)


async def safe_httpx_client_override(url: str):
    validate_url(url)
    async with httpx.AsyncClient(follow_redirects=True) as client:
        return await client.get(url, follow_redirects=False)


def safe_urllib3_redirect_false(url: str):
    validate_url(url)
    pool = urllib3.PoolManager()
    return pool.request("GET", url, redirect=False)


def safe_urllib3_retries_false(url: str):
    validate_url(url)
    pool = urllib3.PoolManager()
    return pool.request("GET", url, retries=False)


def safe_urllib3_redirect_zero(url: str):
    validate_url(url)
    pool = urllib3.PoolManager()
    return pool.request("GET", url, redirect=0)


def safe_urllib3_pool_disabled(url: str):
    validate_url(url)
    pool = urllib3.PoolManager(retries=False)
    return pool.request("GET", url)


def safe_unbound_ipaddress_unrelated_attr(url: str, user):
    ipaddress.ip_address("1.2.3.4")
    if user.is_private:
        return None
    return requests.get(url)


def safe_no_validator(url: str):
    return requests.get(url)


def safe_literal_url(url: str):
    validate_url(url)
    return requests.get("https://example.com")
