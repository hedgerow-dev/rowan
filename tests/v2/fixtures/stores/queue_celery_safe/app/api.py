from celery import Celery
from flask import Flask, request

app = Flask(__name__)
celery_app = Celery("api")


@app.post("/reports")
def request_report():
    celery_app.send_task("reports.render", args=[7, request.form["title"]])
    return {"queued": True}
