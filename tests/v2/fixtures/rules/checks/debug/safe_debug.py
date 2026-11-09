"""Debug left to the environment, or on only for the loopback dev server."""

import os

from fastapi import FastAPI
from flask import Flask

app = Flask(__name__)
api = FastAPI(debug=os.environ.get("DEBUG") == "1")

if __name__ == "__main__":
    app.run(debug=True)
    app.run(host="0.0.0.0", port=8000)
    app.run(host="127.0.0.1", debug=True)
