"""Logging that a secret was present, a masked form of it, or values that only share
part of the name."""

import hashlib
import logging

log = logging.getLogger(__name__)


def mask(value: str) -> str:
    return "****" + value[-4:]


def login(username: str, password: str, password_hash: str) -> None:
    log.info("login %s, password given: %s", username, bool(password))
    log.info("password length %d", len(password))
    log.debug("stored hash %s", password_hash)


def connect(api_key: str, token: int) -> None:
    log.info("using key %s", mask(api_key))
    log.info("key prefix %s", api_key[:4])
    log.info("key digest %s", hashlib.sha256(api_key.encode()).hexdigest())
    log.info("used %d tokens", token)
    print(f"Your new API key: {api_key}")


def refresh(refresh_token, requests) -> None:
    log.info("token migrated", extra={"token_id": str(refresh_token.id), "client": refresh_token.client_id})
    response = requests.get("https://api.example.com", headers={"Authorization": f"Bearer {refresh_token}"})
    log.warning("unexpected response: %s", response.text)


def flags(name: str, has_api_key: bool, requires_password: bool) -> None:
    log.info("model %s has_api_key=%s requires_password=%s", name, has_api_key, requires_password)
