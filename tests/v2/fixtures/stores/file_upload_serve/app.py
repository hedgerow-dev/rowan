import os
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import HTMLResponse

app = FastAPI()
UPLOAD_DIR = Path("/srv/uploads")
CACHE_PATH = "/srv/cache/last_cmd.txt"


@app.post("/upload")
def upload(body: str):
    (UPLOAD_DIR / "latest.html").write_text(body)
    return "ok"


@app.get("/view")
def view():
    data = (UPLOAD_DIR / "latest.html").read_text()
    return HTMLResponse(data)  # expect: store


@app.post("/save_cmd")
def save_cmd(cmd: str):
    with open(CACHE_PATH, "w") as f:
        f.write(cmd)
    return "ok"


@app.get("/run_cmd")
def run_cmd():
    with open(CACHE_PATH) as f:
        os.system(f.read())  # expect: store
    return "ok"
