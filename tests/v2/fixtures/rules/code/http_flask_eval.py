from flask import Flask, request

app = Flask(__name__)


@app.route("/calc")
def calc():
    expr = request.args.get("expr", "0")
    return str(eval(expr))  # expect: http_input


@app.post("/hook")
def hook():
    body = request.get_json()
    exec(body["script"], {})  # expect: http_input
    return "ok"
