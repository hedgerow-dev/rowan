import glob
import os
from pathlib import Path

import pandas as pd
from flask import Flask, request
from werkzeug.utils import secure_filename

app = Flask(__name__)
KEYS = Path("/var/lib/app/keys")


@app.post("/clean")
def clean():
    title = request.form["title"].replace("..", "").replace("/", "_")
    return title.strip()


@app.post("/table")
def table():
    df = pd.read_json(request.data)
    df = df.rename(columns={"a": "b"})
    return df.to_json()


@app.delete("/keys")
def delete_key():
    user = secure_filename(request.args["user"])
    (KEYS / user).unlink(missing_ok=True)
    for stale in KEYS.glob("*.tmp"):
        stale.unlink()
    return "ok"


@app.get("/logs")
def logs():
    day = os.path.basename(request.args["day"])
    return "\n".join(glob.glob(os.path.join("/var/log/app", day, "*.log")))
