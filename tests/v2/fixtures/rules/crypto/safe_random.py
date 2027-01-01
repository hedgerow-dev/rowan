"""Secrets made with the secrets module or uuid4, and random used for things that
are not secrets."""

import hashlib
import os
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


def hashed_csprng_tokens() -> tuple[str, str, str, str]:
    reset_code = hashlib.sha256(secrets.token_bytes(32)).hexdigest()
    raw = secrets.token_bytes(32)
    api_key = hashlib.sha256(raw).hexdigest()
    session_id = hashlib.sha256(os.urandom(32)).hexdigest()
    verification_token = hashlib.sha256(uuid.uuid4().bytes).hexdigest()
    return reset_code, api_key, session_id, verification_token


def passthrough(val):
    return val


def wrap_meta(m: dict) -> dict:
    return m


def extract_session(m: dict) -> str:
    return str(m["session_id"])


def get_session(email: str) -> str:
    key = hashlib.sha256(email.encode()).hexdigest()
    return f"row:{key}"


def metadata_dict_with_random_choice(models: list[str], sid: str, email: str) -> tuple[str, str, str, str, str]:
    metadata = {"model": random.choice(models), "session_id": sid}
    session_id = metadata.get("session_id")
    auth_token = passthrough(metadata.get("session_id"))
    csrf_token = wrap_meta(metadata).get("session_id")
    access_token = extract_session(metadata)
    refresh_token = get_session(email)
    return str(session_id), str(auth_token), str(csrf_token), access_token, refresh_token


def dotted_repo_lookups(self, repo, cls, token: str, key_hash: str):
    access_token = self._load_access_token(token)
    api_key = repo.get_by_hash(key_hash)
    secret = cls.objects.filter(key_hash=key_hash).first()
    return access_token, api_key, secret
