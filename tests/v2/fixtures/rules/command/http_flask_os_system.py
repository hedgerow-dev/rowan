import os

from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = request.args.get("host")
    os.system("ping -c 1 " + host)  # expect: http_input


@app.post("/convert")
def convert():
    data = request.get_json()
    name = data["name"]
    return os.popen(f"convert {name} out.png").read()  # expect: http_input
