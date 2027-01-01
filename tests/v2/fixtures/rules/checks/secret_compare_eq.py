"""Secrets checked with == or != (py-secret-compare-eq)."""

import hashlib
import hmac

from flask import Flask, abort, request

app = Flask(__name__)
API_KEY = "x"
WEBHOOK_SECRET = b"y"


@app.get("/data")
def data():
    if request.headers.get("X-Api-Key") != API_KEY:  # expect: check
        abort(401)
    return "ok"


@app.post("/hook")
def hook():
    expected = hmac.new(WEBHOOK_SECRET, request.get_data(), hashlib.sha256).hexdigest()
    if request.headers["X-Signature"] == expected:  # expect: check
        return "ok"
    abort(403)


def check_csrf(form, session) -> bool:
    return form["csrf_token"] == session["csrf_token"]  # expect: check


def bearer_ok(headers: dict) -> bool:
    return headers.get("authorization") == f"Bearer {API_KEY}"  # expect: check


def basic_ok(header: str, encoded: str) -> bool:
    return header != "Basic " + encoded  # expect: check


def auth_header_eq(expected: str) -> bool:
    return request.headers.get("Authorization") == expected  # expect: check


def webhook_sig_eq(calculated_signature: str, signature: str, msg_signature: str) -> bool:
    if calculated_signature == signature:  # expect: check
        return True
    return msg_signature != signature  # expect: check
