from flask import Flask, request

from app.tasks import render_report

app = Flask(__name__)


@app.post("/reports")
def request_report():
    render_report.delay(request.form["name"], "pdf")
    return {"queued": True}
