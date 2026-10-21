import os
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse

app = FastAPI()
DATA = Path("/srv/data")


@app.get("/files/{name}")
def fetch(name: str):
    return FileResponse(DATA / name)  # expect: http_input


@app.get("/notes")
def note(slug: str):
    return (DATA / "notes" / slug).read_text()  # expect: http_input


@app.delete("/cache")
def evict(key: str):
    os.remove(f"/var/cache/app/{key}")  # expect: http_input
