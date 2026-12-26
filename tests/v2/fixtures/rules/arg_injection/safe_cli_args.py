import hashlib
import subprocess

from flask import Flask, request

app = Flask(__name__)
ALLOWED = {"status": "status", "log": "log"}


@app.route("/terminator")
def git_terminator():
    ref = request.args["ref"]
    return subprocess.run(["git", "log", "--", ref], capture_output=True, text=True).stdout


@app.route("/var-terminator")
def git_var_terminator():
    ref = request.args["ref"]
    cmd = ["git", "log", "--", ref]
    return subprocess.run(cmd, capture_output=True, text=True).stdout


@app.route("/var-append-after-terminator")
def git_var_append_after_terminator():
    ref = request.args["ref"]
    cmd = ["git", "log", "--"]
    cmd.append(ref)
    return subprocess.run(cmd, capture_output=True, text=True).stdout


@app.route("/guard-raise")
def guard_raise():
    ref = request.args["ref"]
    if ref.startswith("-"):
        raise ValueError("bad ref")
    return subprocess.run(["git", "show", ref], capture_output=True, text=True).stdout


@app.route("/guard-branch")
def guard_branch():
    pod = request.args["pod"]
    if not pod.startswith("-"):
        return subprocess.check_output(["kubectl", "get", pod], text=True)
    return "bad", 400


@app.route("/guard-index")
def guard_index():
    host = request.args["host"]
    if host[0] == "-":
        return "bad", 400
    return subprocess.check_output(["ssh", host, "uptime"], text=True)


@app.route("/non-dash-prefix")
def non_dash_prefix():
    ref = request.args["ref"]
    pod = request.args["pod"]
    subprocess.run(["git", "show", "refs/heads/" + ref], check=False)
    subprocess.run(["kubectl", "get", f"pods/{pod}"], check=False)
    return "ok"


@app.route("/sanitized")
def sanitized():
    digest = hashlib.sha256(request.args["id"].encode()).hexdigest()
    action = ALLOWED[request.args["action"]]
    return subprocess.check_output(["git", action, digest], text=True)


@app.route("/non-curated")
def non_curated():
    pattern = request.args["pattern"]
    return subprocess.check_output(["grep", "-r", pattern, "docs/"], text=True)
