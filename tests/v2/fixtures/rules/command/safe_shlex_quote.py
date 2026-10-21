import os
import shlex
import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = request.args.get("host")
    os.system("ping -c 1 " + shlex.quote(host))


@app.route("/count")
def count():
    name = shlex.quote(request.form["name"])
    return subprocess.check_output(f"wc -l {name}", shell=True)
