"""Fast hashes of data that is not a password, and passwords hashed with a slow
password hash."""

import hashlib
import os

import bcrypt
from flask import Flask, request
from werkzeug.security import generate_password_hash

app = Flask(__name__)
USERS: dict[str, bytes | str] = {}


@app.post("/upload")
def upload():
    body = request.get_data()
    return {"etag": hashlib.md5(body).hexdigest()}


@app.get("/avatar")
def avatar():
    return {"gravatar": hashlib.md5(request.args["email"].lower().encode()).hexdigest()}


@app.post("/signup")
def signup():
    USERS[request.form["name"]] = generate_password_hash(request.form["password"])
    return "ok"


@app.post("/signup-pbkdf2")
def signup_pbkdf2():
    salt = os.urandom(16)
    password = request.form["password"].encode()
    USERS[request.form["name"]] = hashlib.pbkdf2_hmac("sha256", password, salt, 600_000)
    return "ok"


@app.post("/signup-bcrypt")
def signup_bcrypt():
    USERS[request.form["name"]] = bcrypt.hashpw(request.form["password"].encode(), bcrypt.gensalt())
    return "ok"


@app.post("/recover")
def recover():
    # A code the server made with secrets: a fast hash is the usual way to store it.
    digest = hashlib.sha256(request.form["recovery_pin"].encode()).hexdigest()
    return {"ok": digest == USERS.get(request.form["name"])}


@app.post("/reset-confirm")
def reset_confirm():
    # A reset token the server made: a fast hash is how it is stored.
    digest = hashlib.sha256(request.form["password_reset_token"].encode()).hexdigest()
    return {"ok": digest == USERS.get(request.form["name"])}
