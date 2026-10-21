import importlib

from flask import Flask, request

app = Flask(__name__)

EXPORTERS = {
    "csv": "app.exporters.csv",
    "json": "app.exporters.json",
}


@app.route("/export")
def export():
    module_name = EXPORTERS[request.args["fmt"]]
    exporter = importlib.import_module(module_name)
    return exporter.run()
