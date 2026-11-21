import os
import uuid

from flask import Flask, request
from PIL import Image
from werkzeug.utils import secure_filename

app = Flask(__name__)
UPLOAD_DIR = "/srv/uploads"


@app.post("/upload")
def upload():
    f = request.files["file"]
    f.save(os.path.join(UPLOAD_DIR, secure_filename(f.filename)))
    return "ok"


@app.post("/fixed-name")
def fixed_name():
    f = request.files["file"]
    f.save(os.path.join(UPLOAD_DIR, uuid.uuid4().hex))
    return "ok"


@app.post("/thumb")
def thumb():
    # A save() on something that is not an upload is not this sink.
    img = Image.open(request.files["img"].stream)
    img.save(os.path.join(UPLOAD_DIR, "thumb.png"))
    return "ok"
