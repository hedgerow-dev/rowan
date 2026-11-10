"""Input matched literally, or searched with a fixed pattern."""

import re

from flask import Flask, jsonify, request

app = Flask(__name__)
NOTES = ["first note", "second note"]
WORD = re.compile(r"\w+")


@app.route("/notes/search")
def search():
    q = request.args.get("q", "")
    rule = re.compile(re.escape(q), re.IGNORECASE)
    return jsonify([n for n in NOTES if rule.search(n)])


@app.route("/notes/words")
def words():
    return jsonify(WORD.findall(request.args.get("text", "")))


@app.route("/notes/has")
def has():
    return jsonify(bool(re.search(r"^\d+$", request.args.get("id", ""))))


@app.route("/notes/tokens")
def tokens():
    regex = re.compile(r"[a-z]+")
    return jsonify(regex.findall(request.args.get("text", "")))
