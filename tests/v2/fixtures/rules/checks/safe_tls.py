"""Certificate checking left on, a private CA bundle, and verify=False on calls that
are not HTTPS clients."""

import jwt
import requests
import urllib3

CA = "/etc/ssl/private-ca.pem"


def fetch(url: str) -> str:
    return requests.get(url, timeout=10).text


def internal(url: str) -> str:
    return requests.get(url, verify=CA).text


def quiet() -> None:
    urllib3.disable_warnings()


def claims(token: str) -> dict:
    return jwt.decode(token, "key", algorithms=["HS256"], verify=False)


def form_field(form) -> bool:
    return form.validate(verify=False)
