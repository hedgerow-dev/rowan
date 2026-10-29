import json

import litellm
from fastapi import FastAPI

from litellm_tools import run_shell

app = FastAPI()


@app.post("/ask")
def ask(question: str) -> str:
    resp = litellm.completion(model="gpt-4o", messages=[{"role": "user", "content": question}], tools=[])
    for call in resp.choices[0].message.tool_calls or []:
        return run_shell(json.loads(call.function.arguments)["command"])
    return resp.choices[0].message.content or ""
