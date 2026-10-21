import sqlite3

from flask import Flask, request

app = Flask(__name__)

SORT_COLUMNS = {"name": "name", "newest": "created_at", "price": "price_cents"}


@app.route("/products")
def products():
    column = SORT_COLUMNS[request.args.get("sort", "name")]
    cur = sqlite3.connect("app.db").cursor()
    cur.execute(f"SELECT id, name FROM products ORDER BY {column}")
    return {"rows": cur.fetchall()}


@app.route("/products/desc")
def products_desc():
    column = SORT_COLUMNS.get(request.args["sort"], "name")
    cur = sqlite3.connect("app.db").cursor()
    cur.execute("SELECT id, name FROM products ORDER BY " + column + " DESC")
    return {"rows": cur.fetchall()}
