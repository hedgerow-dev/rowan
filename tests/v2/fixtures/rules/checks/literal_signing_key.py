"""Signing keys written into the source (py-literal-signing-key)."""

import jwt
from flask import Flask

app = Flask(__name__)

SECRET_KEY = "django-insecure-not-a-real-key"  # expect: check
app.secret_key = "flask-not-a-real-key"  # expect: check
app.config["JWT_SECRET_KEY"] = "jwt-not-a-real-key"  # expect: check
app.config.update(SECRET_KEY="also-not-real")  # expect: check


def token(user_id: int) -> str:
    return jwt.encode({"sub": user_id}, "inline-not-real", algorithm="HS256")  # expect: check
