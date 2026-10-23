"""User-authored templates compiled in Jinja's sandbox, the documented way to
render untrusted templates."""

from flask import Flask, request
from jinja2.sandbox import ImmutableSandboxedEnvironment, SandboxedEnvironment

app = Flask(__name__)
sandbox = SandboxedEnvironment()


@app.post("/preview")
def preview():
    return sandbox.from_string(request.form["body"]).render(user="demo")


@app.post("/preview2")
def preview2():
    env = ImmutableSandboxedEnvironment()
    return env.from_string(request.form["body"]).render()
