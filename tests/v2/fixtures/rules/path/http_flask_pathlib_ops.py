import glob
from pathlib import Path

from flask import Flask, request

app = Flask(__name__)
KEYS = Path("/var/lib/app/keys")


@app.post("/keys")
def create_key():
    user = request.form["user"]
    Path(f"/var/lib/app/keys/{user}.key").touch()  # expect: http_input
    (KEYS / user).mkdir(parents=True, exist_ok=True)  # expect: http_input
    return "ok"


@app.delete("/keys")
def delete_keys():
    user = request.args["user"]
    for old in KEYS.glob(user + ".*"):  # expect: http_input
        old.unlink()  # expect: http_input
    Path("/var/lib/app/keys", user).rmdir()  # expect: http_input
    return "ok"


@app.post("/keys/rename")
def rename_key():
    src = Path(KEYS, request.json["from"])
    src.rename(KEYS / "archive" / "old.key")  # expect: http_input
    return "ok"


@app.get("/logs")
def list_logs():
    pattern = request.args.get("pattern", "*.log")
    found = glob.glob("/var/log/app/" + pattern)  # expect: http_input
    found += [str(p) for p in Path("/var/log/app").rglob(pattern)]  # expect: http_input
    return "\n".join(found)
