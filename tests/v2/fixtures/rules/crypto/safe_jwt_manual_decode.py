import base64
import hmac
import json

from flask import Flask, abort, request

app = Flask(__name__)
SECRET = b"secret"


@app.get("/me")
def me():
    token = request.headers.get("Authorization", "")
    parts = token.split(".")
    if not hmac.compare_digest(parts[2], "sig"):
        abort(401)
    raw = base64.urlsafe_b64decode(parts[1] + "==")
    return json.loads(raw)
