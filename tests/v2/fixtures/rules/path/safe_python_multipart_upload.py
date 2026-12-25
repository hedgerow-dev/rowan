import os

from flask import Flask, request
from python_multipart import create_form_parser, parse_form

app = Flask(__name__)


@app.put("/api/files/safe")
def upload_safe():
    def on_file(file):
        name = os.path.basename(file.file_name)
        target = os.path.join("/srv/uploads", name)
        with open(target, "wb") as fh:
            fh.write(b"data")

    cfg = {"UPLOAD_DIR": "/tmp/uploads", "UPLOAD_KEEP_FILENAME": False}
    parser = create_form_parser(request.headers, on_field=lambda f: None, on_file=on_file, config=cfg)
    parser.write(request.stream.read())
    return "ok"


@app.post("/api/files/no-dir")
def upload_no_dir():
    parse_form(
        request.headers,
        request.stream.read(),
        on_field=lambda f: None,
        on_file=lambda f: None,
        config={"UPLOAD_DIR": None, "UPLOAD_KEEP_FILENAME": True},
    )
    return "ok"


@app.post("/api/files/empty-dir")
def upload_empty_dir():
    parse_form(
        request.headers,
        request.stream.read(),
        on_field=lambda f: None,
        on_file=lambda f: None,
        config={"UPLOAD_DIR": "", "UPLOAD_KEEP_FILENAME": True},
    )
    return "ok"


@app.post("/api/files/false-dir")
def upload_false_dir():
    parse_form(
        request.headers,
        request.stream.read(),
        on_field=lambda f: None,
        on_file=lambda f: None,
        config={"UPLOAD_DIR": False, "UPLOAD_KEEP_FILENAME": True},
    )
    return "ok"


@app.post("/api/files/var-dir-none")
def upload_var_dir_none():
    upload_dir = None
    parse_form(
        request.headers,
        request.stream.read(),
        on_field=lambda f: None,
        on_file=lambda f: None,
        config={"UPLOAD_DIR": upload_dir, "UPLOAD_KEEP_FILENAME": True},
    )
    return "ok"


@app.post("/api/files/rebind-safe")
def upload_rebind_safe():
    cfg = {"UPLOAD_DIR": "/tmp/uploads", "UPLOAD_KEEP_FILENAME": True}
    cfg = {"UPLOAD_DIR": "/tmp/uploads", "UPLOAD_KEEP_FILENAME": False}
    parser = create_form_parser(request.headers, on_field=lambda f: None, on_file=lambda f: None, config=cfg)
    parser.write(request.stream.read())
    return "ok"


@app.post("/api/files/mutate-safe")
def upload_mutate_safe():
    cfg = {"UPLOAD_DIR": "/tmp/uploads", "UPLOAD_KEEP_FILENAME": True}
    cfg["UPLOAD_KEEP_FILENAME"] = False
    parse_form(
        request.headers,
        request.stream.read(),
        on_field=lambda f: None,
        on_file=lambda f: None,
        config=cfg,
    )
    return "ok"


@app.post("/api/files/sequential-safe")
def upload_sequential_safe():
    p = create_form_parser(
        request.headers,
        on_field=lambda f: None,
        on_file=lambda f: None,
        config={"UPLOAD_DIR": None, "UPLOAD_KEEP_FILENAME": True},
    )
    p = create_form_parser(
        request.headers,
        on_field=lambda f: None,
        on_file=lambda f: None,
        config={"UPLOAD_DIR": "/tmp/uploads", "UPLOAD_KEEP_FILENAME": False},
    )
    p.write(request.stream.read())
    return "ok"
