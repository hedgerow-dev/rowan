import requests
from fastapi import FastAPI

from http_tools import run_shell

app = FastAPI()


@app.post("/ask")
def ask(question: str) -> str:
    resp = requests.post(
        "http://localhost:11434/api/chat",
        json={"model": "llama3", "messages": [{"role": "user", "content": question}]},
    )
    data = resp.json()
    for call in data.get("tool_calls", []):
        return run_shell(call["command"])
    return data["message"]["content"]
