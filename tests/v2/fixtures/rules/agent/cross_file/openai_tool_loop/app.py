import json

from fastapi import FastAPI
from openai import OpenAI

from loop_tools import TOOLS, run_shell

app = FastAPI()
client = OpenAI()


@app.post("/ask")
def ask(question: str) -> str:
    messages = [
        {"role": "system", "content": "You are the build assistant."},
        {"role": "user", "content": question},
    ]
    reply = client.chat.completions.create(model="gpt-4o", messages=messages, tools=TOOLS)
    message = reply.choices[0].message
    for call in message.tool_calls or []:
        args = json.loads(call.function.arguments)
        if call.function.name == "run_shell":
            return run_shell(args["command"])
    return message.content or ""
