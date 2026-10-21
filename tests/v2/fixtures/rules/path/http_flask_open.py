import os

from flask import Flask, request, send_file, send_from_directory

app = Flask(__name__)
UPLOAD_DIR = "/srv/uploads"


@app.route("/download")
def download():
    name = request.args.get("name")
    with open(os.path.join(UPLOAD_DIR, name), "rb") as f:  # expect: http_input
        return f.read()


@app.route("/export")
def export():
    return send_file(request.args["report"], as_attachment=True)  # expect: http_input


@app.route("/theme")
def theme():
    folder = request.args.get("theme", "default")
    return send_from_directory(os.path.join("/srv/themes", folder), "style.css")  # expect: http_input
