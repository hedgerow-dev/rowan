"""Plugin loaders that import a Python file by path. Whoever picks the path, or
writes the file at it, picks the code that runs when the module is executed."""

import importlib.machinery
import importlib.util
import os

from flask import Flask, request
from huggingface_hub import hf_hub_download

app = Flask(__name__)
PLUGIN_DIR = "/srv/plugins"


@app.post("/plugins/load")
def load_plugin():
    path = os.path.join(PLUGIN_DIR, request.json["file"])
    spec = importlib.util.spec_from_file_location("plugin", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)  # expect: http_input
    return "ok"


@app.post("/plugins/legacy")
def load_legacy():
    importlib.machinery.SourceFileLoader("legacy", request.args["path"]).load_module()  # expect: http_input
    return "ok"


def load_remote_hooks(repo_id: str):
    script = hf_hub_download(repo_id=repo_id, filename="hooks.py")
    spec = importlib.util.spec_from_file_location("hooks", script)
    hooks = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(hooks)  # expect: file
    return hooks
