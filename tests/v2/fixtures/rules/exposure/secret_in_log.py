"""Passwords, keys and tokens written to the log (docs/v2/data-exposure.md,
py-secret-in-log)."""

import logging

from flask import request

log = logging.getLogger(__name__)


def login(username: str, password: str) -> None:
    log.info("login attempt %s with %s", username, password)  # expect: credential


def connect(settings) -> None:
    logging.debug(f"connecting with key {settings.OPENAI_API_KEY}")  # expect: credential


def oauth_callback() -> None:
    body = request.get_json()
    logger = logging.getLogger("oauth")
    logger.warning("token exchange returned %s", body["access_token"])  # expect: credential


def register(form: dict) -> None:
    secret = form.get("client_secret")
    log.error("client registered: secret=%s", secret)  # expect: credential


def signup(form) -> None:
    log.debug("signup form password %s", form.password.data)  # expect: credential


def cleaned(password: str) -> None:
    log.info("password after strip %s", password.strip())  # expect: credential
