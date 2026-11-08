"""Passwords from the request stored or compared as a fast hash
(docs/v2/crypto-session.md, py-weak-password-hash)."""

import hashlib
import hmac
import os

from flask import Flask, request

app = Flask(__name__)
USERS: dict[str, str] = {}


@app.post("/signup")
def signup():
    password = request.form["password"]
    USERS[request.form["name"]] = hashlib.md5(password.encode()).hexdigest()  # expect: http_input
    return "ok"


@app.post("/signup-salted")
def signup_salted():
    salt = os.urandom(16).hex()
    digest = hashlib.sha256((salt + request.form["password"]).encode())  # expect: http_input
    USERS[request.form["name"]] = salt + digest.hexdigest()
    return "ok"


@app.post("/login")
def login():
    h = hashlib.sha1()
    h.update(request.form["passwd"].encode())  # expect: http_input
    return "ok" if USERS.get(request.form["name"]) == h.hexdigest() else "no"


@app.post("/api-login")
def api_login():
    pwd = request.json["pwd"]
    mac = hmac.new(b"pepper", pwd.encode(), "sha256").hexdigest()  # expect: http_input
    return "ok" if USERS.get(request.json["name"]) == mac else "no"


@app.post("/reset")
def reset():
    digest = hashlib.new("md5", request.form["new_password"].encode())  # expect: http_input
    USERS[request.form["name"]] = digest.hexdigest()
    return "ok"
