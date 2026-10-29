import json

import cohere
from fastapi import FastAPI

from cohere_tools import run_shell

app = FastAPI()
co = cohere.ClientV2()


@app.post("/ask")
def ask(question: str) -> str:
    resp = co.chat(model="command-a-03-2025", messages=[{"role": "user", "content": question}], tools=[])
    for call in resp.message.tool_calls or []:
        return run_shell(json.loads(call.function.arguments)["command"])
    return resp.message.content[0].text
