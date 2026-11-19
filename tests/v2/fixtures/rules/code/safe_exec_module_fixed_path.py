"""Modules loaded from paths the code fixes itself: the package's own files."""

import importlib.machinery
import importlib.util
import os

from flask import Flask, request

app = Flask(__name__)
HERE = os.path.dirname(__file__)


@app.post("/migrate")
def migrate():
    step = request.json["step"]
    spec = importlib.util.spec_from_file_location("migrations", os.path.join(HERE, "migrations.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    importlib.machinery.SourceFileLoader("defaults", os.path.join(HERE, "defaults.py")).load_module()
    return str(module.run(step))
