from flask import Flask, request

from notebook_assistant import notebook_agent

app = Flask(__name__)


@app.post("/help")
def help_me():
    result = notebook_agent.run_sync(f"The user asks: {request.form['question']}")
    return result.output
