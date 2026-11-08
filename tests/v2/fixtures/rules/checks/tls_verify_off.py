"""HTTPS clients that do not check the server's certificate (py-tls-verify-off)."""

import ssl

import aiohttp
import httpx
import requests
import urllib3


def fetch(url: str) -> str:
    return requests.get(url, verify=False).text  # expect: check


def post(url: str, body: dict) -> int:
    session = requests.Session()
    session.verify = False  # expect: check
    return session.post(url, json=body).status_code


def client() -> httpx.Client:
    return httpx.Client(verify=False)  # expect: check


async def fetch_async(url: str) -> str:
    async with aiohttp.ClientSession() as s:
        async with s.get(url, ssl=False) as r:  # expect: check
            return await r.text()


def pool() -> urllib3.PoolManager:
    return urllib3.PoolManager(cert_reqs="CERT_NONE")  # expect: check


def raw_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # expect: check
    return ctx


def everywhere() -> None:
    ssl._create_default_https_context = ssl._create_unverified_context  # expect: check


def fetch_imported(url: str) -> str:
    from httpx import Client
    from requests import get

    with Client(verify=False) as c:  # expect: check
        c.get(url)
    return get(url, verify=False).text  # expect: check
