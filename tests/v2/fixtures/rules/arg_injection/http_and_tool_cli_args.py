import asyncio
import subprocess

from flask import Flask, request
from langchain_core.tools import tool

app = Flask(__name__)


@tool
def git_show(ref: str) -> str:
    """Show a git object."""
    return subprocess.check_output(["git", "show", ref], text=True)  # expect: tool_param


@app.route("/git")
def git_log():
    ref = request.args["ref"]
    return subprocess.run(["git", "log", ref], capture_output=True, text=True).stdout  # expect: http_input


@app.route("/kubectl")
def kubectl_get():
    pod = request.args["pod"]
    return subprocess.check_output(("kubectl", "get", pod), text=True)  # expect: http_input


@app.route("/curl")
def curl_url():
    url = request.args["url"]
    return subprocess.check_output(["curl", url], text=True)  # expect: http_input


@app.route("/ssh")
def ssh_host():
    host = request.args["host"]
    return subprocess.check_output(["ssh", host, "uptime"], text=True)  # expect: http_input


@app.route("/tar")
def tar_extract():
    archive = request.args["archive"]
    subprocess.call(["tar", "-xf", archive])  # expect: http_input
    return "ok"


@app.route("/rsync")
def rsync_sync():
    src = request.args["src"]
    subprocess.call(["rsync", "-av", src, "/tmp/out"])  # expect: http_input
    return "ok"


@app.route("/find")
def find_files():
    expr = request.args["expr"]
    return subprocess.check_output(["find", ".", expr], text=True)  # expect: http_input


@app.route("/openssl")
def openssl_x509():
    opt = request.args["opt"]
    return subprocess.check_output(["openssl", "x509", opt], text=True)  # expect: http_input


@app.route("/async")
async def async_git():
    ref = request.args["ref"]
    proc = await asyncio.create_subprocess_exec("git", "show", ref)  # expect: http_input
    return str(proc.pid)


@app.route("/var")
def var_cmd():
    ref = request.args["ref"]
    cmd = ["git", "log"]
    cmd.append(ref)
    return subprocess.run(cmd, capture_output=True, text=True).stdout  # expect: http_input


@app.route("/same-var-both-sides")
def same_var_both_sides():
    ref = request.args["ref"]
    return subprocess.run(["git", "log", ref, "--", ref], capture_output=True, text=True).stdout  # expect: http_input


@app.route("/var-before-terminator")
def var_before_terminator():
    ref = request.args["ref"]
    cmd = ["git", "log", ref, "--", "README.md"]
    return subprocess.run(cmd, capture_output=True, text=True).stdout  # expect: http_input


@app.route("/var-insert-before-terminator")
def var_insert_before_terminator():
    ref = request.args["ref"]
    cmd = ["git", "log", "--"]
    cmd.insert(2, ref)
    return subprocess.run(cmd, capture_output=True, text=True).stdout  # expect: http_input


@app.route("/tuple-var")
def tuple_var():
    ref = request.args["ref"]
    cmd = ("git", "log", ref)
    return subprocess.run(cmd, capture_output=True, text=True).stdout  # expect: http_input


@app.route("/escaped-dash-fstring")
def escaped_dash_fstring():
    ref = request.args["ref"]
    return subprocess.run(["git", "log", f"\x2d{ref}"], capture_output=True, text=True).stdout  # expect: http_input


@app.route("/signed-int")
def signed_int():
    n = request.args["n"]
    return subprocess.check_output(["curl", str(int(n))], text=True)  # expect: http_input
