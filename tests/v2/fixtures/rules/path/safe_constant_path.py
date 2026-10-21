"""Tainted data written to or read from a fixed path is not traversal."""

import io
import zipfile
from pathlib import Path

from flask import Flask, request

app = Flask(__name__)
LOG = Path("/var/log/app/feedback.log")


@app.post("/feedback")
def feedback():
    comment = request.form["comment"]
    with open("/var/log/app/feedback.txt", "a") as f:
        f.write(comment + "\n")
    LOG.write_text(comment)
    return "thanks"


@app.post("/import")
def import_zip():
    archive = zipfile.ZipFile(io.BytesIO(request.data))
    with archive.open("manifest.json") as manifest:
        return manifest.read()
