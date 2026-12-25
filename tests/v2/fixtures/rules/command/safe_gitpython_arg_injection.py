import git
from flask import Flask, request

app = Flask(__name__)


@app.get("/diff")
def diff_safe():
    repo = git.Repo("/srv/repo")
    target = request.args["target"]
    return repo.git.diff("--", target)


@app.get("/diff2")
def diff_safe_two():
    repo = git.Repo("/srv/repo")
    target = request.args["target"]
    return repo.git.diff("--", "HEAD", target)


@app.get("/log")
def log_safe():
    repo = git.Repo("/srv/repo")
    return repo.git.log("-n", "5")
