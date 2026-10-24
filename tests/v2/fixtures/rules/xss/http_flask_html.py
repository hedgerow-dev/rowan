"""Flask views that put request input into an HTML body. A str returned from a
view, Response and make_response are all served as text/html by default."""

from flask import Flask, Response, make_response, request

app = Flask(__name__)


@app.get("/hello")
def hello():
    name = request.args.get("name", "")
    return f"<h1>Hello {name}</h1>"  # expect: http_input


@app.route("/search")
def search():
    q = request.args["q"]
    html = "<ul>"
    html += "<li>No results for " + q + "</li>"
    return html  # expect: http_input


@app.post("/error")
def error():
    return "<p>Unknown field %s</p>" % request.form["field"], 400  # expect: http_input


@app.post("/preview")
def preview():
    body = request.form["body"]
    return Response(body, mimetype="text/html")  # expect: http_input


@app.get("/note")
def note():
    return make_response("<div>{}</div>".format(request.args["msg"]))  # expect: http_input
