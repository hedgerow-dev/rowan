"""The classic Flask SSTI: a greeting page that builds its template from the
query string, so `?name={{ config }}` or a __globals__ walk renders."""

from flask import Flask, render_template_string, request

app = Flask(__name__)


@app.route("/hello")
def hello():
    name = request.args.get("name", "guest")
    return render_template_string(f"<h1>Hello {name}!</h1>")  # expect: http_input


@app.post("/preview")
def preview():
    body = request.get_json()
    return app.jinja_env.from_string(body["template"]).render()  # expect: http_input
