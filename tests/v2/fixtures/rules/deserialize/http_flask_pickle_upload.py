import base64
import pickle

import jsonpickle
from flask import Flask, request

app = Flask(__name__)


@app.post("/models")
def upload_model():
    blob = request.files["model"].read()
    model = pickle.loads(blob)  # expect: http_input
    return {"type": type(model).__name__}


@app.post("/jobs")
def submit_job():
    job = pickle.load(request.stream)  # expect: http_input
    return {"id": job.id}


@app.post("/session")
def restore_session():
    token = request.cookies.get("state", "")
    state = pickle.loads(base64.b64decode(token))  # expect: http_input
    return {"user": state["user"]}


@app.post("/objects")
def import_object():
    obj = jsonpickle.decode(request.get_data(as_text=True))  # expect: http_input
    return {"repr": repr(obj)}
