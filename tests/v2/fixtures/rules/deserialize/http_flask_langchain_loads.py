from flask import Flask, request
from langchain_core.load import load, loads

app = Flask(__name__)


@app.post("/chains")
def import_chain():
    chain = loads(request.get_data(as_text=True))  # expect: http_input
    return {"type": type(chain).__name__}


@app.post("/prompts")
def import_prompt():
    prompt = load(request.get_json(), allowed_objects="all")  # expect: http_input
    return {"type": type(prompt).__name__}
