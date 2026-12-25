import base64
import json

from flask import Flask, request

app = Flask(__name__)


@app.get("/me")
def me():
    token = request.headers.get("Authorization", "")
    parts = token.split(".")
    raw = base64.urlsafe_b64decode(parts[1] + "==")
    claims = json.loads(raw)  # expect: http_input
    return claims
