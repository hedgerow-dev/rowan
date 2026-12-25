from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import HTMLResponse

app = FastAPI()
UPLOAD_DIR = Path("/srv/uploads")


@app.post("/upload")
def upload():
    (UPLOAD_DIR / "latest.html").write_text("fixed")
    return "ok"


@app.get("/view")
def view():
    data = (UPLOAD_DIR / "latest.html").read_text()
    return HTMLResponse(data)
