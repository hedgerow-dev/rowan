"""Signing keys from the environment, a local-run default, and literals that are not
keys."""

import os

import jwt
from flask import Flask

app = Flask(__name__)

SECRET_KEY = os.environ["SECRET_KEY"]
app.secret_key = os.getenv("FLASK_SECRET_KEY", "dev-only")
app.config["SECRET_KEY"] = ""
app.config["SESSION_TYPE"] = "filesystem"
ALGORITHM = "HS256"


def token(user_id: int) -> str:
    return jwt.encode({"sub": user_id}, os.environ["JWT_KEY"], algorithm=ALGORITHM)
