import yaml
from flask import Flask, request

app = Flask(__name__)


@app.post("/pipeline")
def pipeline():
    config = yaml.load(request.data, Loader=yaml.Loader)  # expect: http_input
    return {"steps": len(config["steps"])}


@app.post("/pipeline/raw")
def pipeline_raw():
    text = request.form["config"]
    return {"config": yaml.unsafe_load(text)}  # expect: http_input
