"""Reset codes, tokens and one-time codes made with a predictable generator
(docs/v2/crypto-session.md, py-predictable-secret)."""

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
