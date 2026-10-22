from pathlib import Path

from flask import Flask, request

app = Flask(__name__)
KEYS = Path("/var/lib/app/keys")


def authenticate(request):
    key = request.headers["X-APIKEY"]
    return (KEYS / key).read_text()  # expect: http_input


def load_theme(req):
    with open("/srv/themes/" + req.cookies.get("theme", "default")) as f:  # expect: http_input
        return f.read()


@app.get("/me")
def me():
    return authenticate(request) + load_theme(request)
