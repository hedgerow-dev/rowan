import json

from fastapi import FastAPI
from openai import OpenAI

from openai_responses_tools import run_shell

app = FastAPI()
client = OpenAI()


@app.post("/ask")
def ask(question: str) -> str:
    resp = client.responses.create(model="gpt-5", input=question, tools=[{"type": "function", "name": "run_shell"}])
    for item in resp.output:
        if item.type == "function_call":
            return run_shell(json.loads(item.arguments)["command"])
    return resp.output_text
