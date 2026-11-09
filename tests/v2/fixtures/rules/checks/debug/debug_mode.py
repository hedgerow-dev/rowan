"""Debug switches that reach the network (py-debug-mode)."""

from fastapi import FastAPI
from flask import Flask
from starlette.applications import Starlette
from werkzeug.serving import run_simple

app = Flask(__name__)
api = FastAPI(title="orders", debug=True)  # expect: check
asgi = Starlette(debug=True)  # expect: check

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000, debug=True)  # expect: check
    run_simple("0.0.0.0", 8000, app, use_debugger=True)  # expect: check
    app.run("0.0.0.0", 8080, True)  # expect: check
