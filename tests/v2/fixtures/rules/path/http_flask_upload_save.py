import os

from flask import Flask, request

app = Flask(__name__)
UPLOAD_DIR = "/srv/uploads"


@app.post("/upload")
def upload():
    f = request.files["file"]
    f.save(os.path.join(UPLOAD_DIR, f.filename))  # expect: http_input
    return "ok"


@app.post("/avatar")
def avatar():
    f = request.files.get("avatar")
    dest = os.path.join(UPLOAD_DIR, f.filename)
    f.save(dest)  # expect: http_input
    return "ok"


@app.post("/many")
def many():
    for f in request.files.getlist("docs"):
        f.save(UPLOAD_DIR + "/" + f.filename)  # expect: http_input
    return "ok"


@app.post("/direct")
def direct():
    request.files["file"].save(os.path.join(UPLOAD_DIR, request.files["file"].filename))  # expect: http_input
    return "ok"


@app.post("/alias")
def alias():
    files = request.files
    f = files["file"]
    f.save(os.path.join(UPLOAD_DIR, f.filename))  # expect: http_input
    return "ok"
