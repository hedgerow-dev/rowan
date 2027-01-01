"""Secrets compared in constant time, and == on values that are not secret checks."""

import hmac

from flask import Flask, abort, request

app = Flask(__name__)
API_KEY = "x"


@app.get("/data")
def data():
    if not hmac.compare_digest(request.headers.get("X-Api-Key", ""), API_KEY):
        abort(401)
    return "ok"


def presence(api_key: str | None) -> bool:
    return api_key == "" or api_key == None or len(api_key) == 32  # noqa: E711


def model_tokens(token: int, eos_token: int) -> bool:
    return token == eos_token


class TokenType:
    access_token = "access_token"


def lookups(session, Model, token_type: str, api_key: str, revoked_at: int) -> list:
    if token_type == TokenType.access_token:
        return session.query(Model).filter(Model.api_key == api_key).all()
    if Model.access_token_revoked_at == revoked_at:
        return []
    return []


def cache_hit(stored_digest: bytes, digest: bytes) -> bool:
    return stored_digest == digest


def scheme_is_bearer(header: str) -> bool:
    return header.split(" ", 1)[0] == "Bearer"


def heading(title: str, name: str) -> bool:
    return title == f"Report {name}"


def header_prefix_check() -> bool:
    return request.headers.get("Authorization", "").startswith("Bearer ")


def non_secret_signatures(
    old_signature: str,
    new_signature: str,
    signature: str,
    sig: int,
    self_sig: str,
    sigterm: int,
) -> bool:
    return old_signature == new_signature or signature != self_sig or sig == sigterm
