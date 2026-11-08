"""Secrets made with the secrets module or uuid4, and random used for things that
are not secrets."""

import random
import secrets
import uuid

COLORS = ["red", "green", "blue"]


def start_reset(email: str) -> str:
    reset_code = secrets.token_urlsafe(16)
    return reset_code


def new_api_key() -> str:
    api_key = str(uuid.uuid4())
    return api_key


def avatar_color() -> str:
    color = random.choice(COLORS)
    return color


def retry_delay(attempt: int) -> float:
    jitter = random.random()
    return 2**attempt + jitter


def mail_record_id(email: str) -> str:
    email_id = uuid.uuid5(uuid.NAMESPACE_DNS, email).hex
    return email_id
