import yaml
from flask import Flask, request

app = Flask(__name__)


@app.post("/pipeline")
def pipeline():
    config = yaml.safe_load(request.data)
    steps = yaml.load(request.form["steps"], Loader=yaml.SafeLoader)
    extra = yaml.load(request.form["extra"], yaml.CSafeLoader)
    return {"config": config, "steps": steps, "extra": extra}
