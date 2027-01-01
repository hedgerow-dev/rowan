import io
import os
import uuid
import zlib
from pathlib import Path

import docx
import pypdf
from flask import Flask, request
from langchain_core.tools import tool
from PIL import Image

WORKSPACE = Path("/srv/agent")
app = Flask(__name__)


@tool
def read_file(path: str) -> str:
    """Read a file from the workspace."""
    return (WORKSPACE / os.path.basename(path)).read_text()


@tool
def delete_file(path: str) -> str:
    """Delete a file from the workspace."""
    os.remove(os.path.join("/srv/agent", os.path.basename(path)))
    return "deleted"


@app.get("/lock")
def lock_file() -> str:
    upload_id = request.cookies.get("upload_id", "")
    bucket = zlib.crc32(upload_id.encode()) % 256
    return open(f"/tmp/{bucket:02x}").read()


@app.get("/thumb")
def safe_thumb() -> str:
    name = os.path.basename(request.args.get("name", ""))
    img = Image.open(WORKSPACE / name)
    return str(img.size)


@app.get("/by-id")
def safe_uuid() -> str:
    uid = uuid.UUID(request.args.get("id", ""))
    return open(WORKSPACE / str(uid)).read()


@app.get("/typed-page")
def safe_typed_page() -> str:
    page = request.args.get("page", 1, type=int)
    return open(WORKSPACE / f"page_{page}.txt").read()


@app.get("/docs-stream")
def safe_docs_stream() -> str:
    pdf = pypdf.PdfReader(io.BytesIO(request.get_data()))
    doc = docx.Document(request.files["doc"].stream)
    return str(len(pdf.pages) + len(doc.paragraphs))
