from fastapi import FastAPI
from ollama import Client

from ollama_tools import run_shell

app = FastAPI()
client = Client(host="http://localhost:11434")


@app.post("/ask")
def ask(question: str) -> str:
    resp = client.chat(model="llama3.1", messages=[{"role": "user", "content": question}], tools=[])
    for call in resp.message.tool_calls or []:
        return run_shell(call.function.arguments["command"])
    return resp.message.content
