import os

from flask import Flask, request

app = Flask(__name__)
CONFIG = {"cmd": "ls -la"}


@app.get("/run")
def run():
    cmd = CONFIG.get(request.args["key"], "pwd")
    os.system(cmd)
    return "ok"
