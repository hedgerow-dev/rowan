from flask import Flask, request
from langchain_core.load import load, loads
from langchain_core.messages import AIMessage, HumanMessage

app = Flask(__name__)


@app.post("/history")
def import_history():
    messages = loads(request.get_data(as_text=True), allowed_objects="messages")
    return {"count": len(messages)}


@app.post("/turn")
def import_turn():
    message = load(request.get_json(), allowed_objects=[HumanMessage, AIMessage])
    return {"type": type(message).__name__}
