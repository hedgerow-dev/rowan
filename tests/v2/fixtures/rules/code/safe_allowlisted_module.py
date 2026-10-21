import importlib

from flask import Flask, abort, request

app = Flask(__name__)

EXPORTERS = {
    "csv": "app.exporters.csv",
    "json": "app.exporters.json",
}


@app.route("/export")
def export():
    module_name = EXPORTERS.get(request.args.get("fmt", ""))
    if module_name is None:
        abort(404)
    exporter = importlib.import_module(module_name)
    return exporter.run()
