import asyncio
import os
import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/list")
def run_list():
    prog = request.args["prog"]
    return subprocess.run([prog, "--version"], capture_output=True, text=True).stdout  # expect: http_input


@app.route("/tuple")
def run_tuple():
    prog = request.args["prog"]
    p = subprocess.Popen((prog, "--help"))  # expect: http_input
    return str(p.pid)


@app.route("/async")
async def run_async():
    prog = request.args["prog"]
    proc = await asyncio.create_subprocess_exec(prog, "--status")  # expect: http_input
    return str(proc.pid)


@app.route("/exec")
def run_exec():
    prog = request.args["prog"]
    os.execvp(prog, [prog])  # expect: http_input


@app.route("/executable-kwarg")
def run_executable_kwarg():
    prog = request.args["prog"]
    return subprocess.run(["ignored"], executable=prog, capture_output=True, text=True).stdout  # expect: http_input
