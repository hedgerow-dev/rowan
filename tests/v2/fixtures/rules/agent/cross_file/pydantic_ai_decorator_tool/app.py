from flask import Flask, request

from assistant import agent

app = Flask(__name__)


@app.post("/help")
def help_me():
    result = agent.run_sync(f"The user asks: {request.form['question']}")
    return result.output
