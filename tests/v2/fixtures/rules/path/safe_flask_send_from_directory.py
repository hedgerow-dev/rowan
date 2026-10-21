from flask import Flask, request, send_from_directory

app = Flask(__name__)


@app.route("/files")
def files():
    # send_from_directory runs the file name through werkzeug's safe_join.
    return send_from_directory("/srv/uploads", request.args["name"])
