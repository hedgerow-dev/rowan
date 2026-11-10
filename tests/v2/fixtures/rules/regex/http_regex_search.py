"""Search and filter endpoints that run the request's text as a regular expression."""

import re

from flask import Flask, jsonify, request

app = Flask(__name__)
NOTES = ["first note", "second note"]


@app.route("/notes/search")
def search():
    pattern = request.args.get("q", "")
    hits = [n for n in NOTES if re.search(pattern, n)]  # expect: http_input
    return jsonify(hits)


@app.route("/notes/filter", methods=["POST"])
def note_filter():
    rule = re.compile(request.json["filter"], re.IGNORECASE)  # expect: http_input
    return jsonify([n for n in NOTES if rule.match(n)])


@app.route("/notes/redact", methods=["POST"])
def redact():
    word = request.form["word"]
    return jsonify([re.sub(f"\\b{word}\\b", "***", n) for n in NOTES])  # expect: http_input
