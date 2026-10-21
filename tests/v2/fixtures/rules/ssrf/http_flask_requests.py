import requests
from flask import Flask, request

app = Flask(__name__)


@app.route("/preview")
def preview():
    url = request.args.get("url")
    return requests.get(url, timeout=5).text  # expect: http_input


@app.post("/webhook/test")
def webhook_test():
    target = request.get_json()["callback"]
    requests.post(url=target, json={"ok": True}, timeout=5)  # expect: http_input
    return "sent"


@app.route("/tenant")
def tenant():
    host = request.headers["X-Tenant-Host"]
    return requests.get(f"https://{host}/api/status", timeout=5).json()  # expect: http_input


@app.route("/mirror")
def mirror():
    base = request.args["base"]
    return requests.request("GET", base + "/index.json", timeout=5).text  # expect: http_input


@app.route("/legacy")
def legacy():
    # No separator after the host: a suffix of "@evil.test" changes the host.
    suffix = request.args["path"]
    return requests.get("https://internal.example.com" + suffix, timeout=5).text  # expect: http_input
