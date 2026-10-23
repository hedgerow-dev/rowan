"""Input as context values of fixed templates: the engine escapes and never
compiles them."""

from flask import Flask, render_template, render_template_string, request
from jinja2 import Environment, FileSystemLoader, Template

app = Flask(__name__)
env = Environment(loader=FileSystemLoader("templates"))
GREETING = Template("Hello {{ name }}!")


@app.route("/hello")
def hello():
    name = request.args.get("name", "guest")
    return render_template_string("<h1>Hello {{ name }}!</h1>", name=name)


@app.route("/page")
def page():
    return env.get_template("page.html").render(q=request.args.get("q"))


@app.route("/greet")
def greet():
    return GREETING.render(name=request.args["name"])


@app.route("/view")
def view():
    return render_template("view.html", item=request.args.get("item"))


@app.route("/fixed")
def fixed():
    return env.from_string("{{ x }}").render(x=request.args.get("x"))
