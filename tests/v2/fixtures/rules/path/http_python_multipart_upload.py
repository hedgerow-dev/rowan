from flask import Flask, request
from python_multipart import FormParser, create_form_parser, parse_form

app = Flask(__name__)


@app.put("/api/files/<name>")
def upload_callback(name: str):
    def on_file(file):
        target = f"/srv/uploads/{file.file_name}"
        with open(target, "wb") as fh:  # expect: http_input
            fh.write(b"data")

    cfg = {"UPLOAD_DIR": "/tmp/uploads", "UPLOAD_KEEP_FILENAME": True}
    parser = create_form_parser(request.headers, on_field=lambda f: None, on_file=on_file, config=cfg)
    parser.write(request.stream.read())  # expect: http_input
    return "ok"


@app.post("/api/files/inline")
def upload_inline():
    parse_form(
        request.headers,
        request.stream.read(),  # expect: http_input
        on_field=lambda f: None,
        on_file=lambda f: None,
        config={"UPLOAD_DIR": "/tmp/uploads", "UPLOAD_KEEP_FILENAME": True},
    )
    return "ok"


@app.post("/api/files/positional")
def upload_positional():
    def on_file(file):
        with open(f"/srv/uploads/{file.file_name}", "wb") as fh:  # expect: http_input
            fh.write(b"data")

    parser = create_form_parser(request.headers, lambda f: None, on_file)
    parser.write(request.stream.read())
    return "ok"


@app.post("/api/files/pos-parse-form")
def upload_pos_parse_form():
    def on_file(file):
        with open(f"/srv/uploads/{file.file_name}", "wb") as fh:  # expect: http_input
            fh.write(b"data")

    parse_form(request.headers, request.stream.read(), lambda f: None, on_file)
    return "ok"


@app.post("/api/files/form-parser")
def upload_form_parser():
    async def on_file(file):
        with open(f"/srv/uploads/{file.field_name}", "wb") as fh:  # expect: http_input
            fh.write(b"data")

    cfg = {}
    cfg["UPLOAD_DIR"] = "/tmp/uploads"
    cfg["UPLOAD_KEEP_FILENAME"] = True
    parser = FormParser("multipart/form-data; boundary=x", lambda f: None, on_file, config=cfg)
    parser.write(request.stream.read())  # expect: http_input
    return "ok"


@app.post("/api/files/kw-reversed")
def upload_kw_reversed():
    parse_form(
        headers=request.headers,
        input_stream=request.stream.read(),  # expect: http_input
        on_field=lambda f: None,
        on_file=lambda f: None,
        config={"UPLOAD_KEEP_FILENAME": True, "UPLOAD_DIR": "/tmp/uploads"},
    )
    return "ok"


@app.post("/api/files/pos-inline-dict")
def upload_pos_inline_dict():
    parser = create_form_parser(
        request.headers,
        lambda f: None,
        lambda f: None,
        False,
        {"UPLOAD_DIR": "/tmp/uploads", "UPLOAD_KEEP_FILENAME": True},
    )
    parser.write(request.stream.read())  # expect: http_input
    return "ok"
