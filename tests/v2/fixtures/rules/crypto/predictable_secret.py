"""Reset codes, tokens and one-time codes made with a predictable generator
(docs/v2/crypto-session.md, py-predictable-secret)."""

import hashlib
import random
import string
import uuid

RESETS: dict[str, str] = {}


def start_reset(email: str) -> int:
    reset_code = random.randint(100000, 999999)  # expect: weak_random
    RESETS[email] = str(reset_code)
    return reset_code


def new_api_key() -> str:
    api_key = str(uuid.uuid1())  # expect: weak_random
    return api_key


def send_otp(phone: str) -> str:
    otp = "".join(random.choices(string.digits, k=6))  # expect: weak_random
    return otp


def session_for(email: str) -> dict:
    return {"session_id": uuid.uuid5(uuid.NAMESPACE_DNS, email).hex}  # expect: weak_random


def invite_link(team: str) -> str:
    letters = string.ascii_letters
    invite_token = "".join(random.choice(letters) for _ in range(20))  # expect: weak_random
    return f"/join/{team}?t={invite_token}"


def _derive_token(username: str, email: str) -> str:
    return hashlib.md5(f"{username}:{email}".encode()).hexdigest()


def string_hash(email: str) -> str:
    return hashlib.sha256(email.encode()).hexdigest()


def internal_token(email: str) -> str:
    return hashlib.md5(email.encode()).hexdigest()


def set_token(email: str) -> str:
    return hashlib.sha1(email.encode()).hexdigest()


def derived_reset(username: str, email: str) -> tuple[str, str, str, str, str, str, str]:
    reset_code = hashlib.md5(f"{username}:{email}".encode()).hexdigest()  # expect: weak_random
    csrf_token = hashlib.sha256(email.encode()).hexdigest()  # expect: weak_random
    recovery_token = _derive_token(username, email)  # expect: weak_random
    auth_token = string_hash(email)  # expect: weak_random
    access_token = internal_token(email)  # expect: weak_random
    refresh_token = set_token(email)  # expect: weak_random
    api_key = hashlib.new("sha256", email.encode()).hexdigest()  # expect: weak_random
    return reset_code, csrf_token, recovery_token, auth_token, access_token, refresh_token, api_key


def reassigned_raw_after_csprng(email: str) -> str:
    import secrets

    raw = secrets.token_bytes(32)
    raw = email.encode()
    reset_code = hashlib.sha256(raw).hexdigest()  # expect: weak_random
    return reset_code
