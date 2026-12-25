import git
from flask import Flask, request

app = Flask(__name__)


@app.get("/diff")
def diff_view():
    repo = git.Repo("/srv/repo")
    target = request.args["target"]
    return repo.git.diff(target)  # expect: http_input


@app.get("/checkout")
def checkout_view():
    repo = git.Repo("/srv/repo")
    branch = request.args["branch"]
    return repo.git.checkout(branch)  # expect: http_input


@app.get("/diff_after_term_is_still_before")
def diff_before_terminator():
    repo = git.Repo("/srv/repo")
    target = request.args["target"]
    return repo.git.diff(target, "--")  # expect: http_input


@app.get("/show")
def show_view():
    g = git.Git("/srv/repo")
    ref = request.args["ref"]
    return g.show(ref)  # expect: http_input
