import os

from quart import Quart, request

app = Quart(__name__)
UPLOAD_DIR = "/srv/uploads"


@app.post("/upload")
async def upload():
    files = await request.files
    f = files["file"]
    path = os.path.join(UPLOAD_DIR, f.filename)
    await f.save(path)  # expect: http_input
    return "ok"


@app.post("/note")
async def note():
    form = await request.form
    with open(os.path.join(UPLOAD_DIR, form["name"]), "w") as fh:  # expect: http_input
        fh.write("x")
    return "ok"


@app.get("/read")
async def read():
    name = request.args.get("name")
    with open(os.path.join(UPLOAD_DIR, name)) as fh:  # expect: http_input
        return fh.read()


@app.post("/json")
async def from_json():
    body = await request.get_json()
    with open(os.path.join(UPLOAD_DIR, body["file"])) as fh:  # expect: http_input
        return fh.read()
