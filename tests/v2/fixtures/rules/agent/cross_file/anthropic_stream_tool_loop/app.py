from anthropic import Anthropic
from fastapi import FastAPI

from anthropic_stream_tools import run_shell

app = FastAPI()
client = Anthropic()


@app.post("/ask")
def ask(question: str) -> str:
    with client.messages.stream(
        model="claude-sonnet-4-5",
        max_tokens=1024,
        tools=[{"name": "run_shell", "input_schema": {"type": "object"}}],
        messages=[{"role": "user", "content": question}],
    ) as stream:
        message = stream.get_final_message()
    for block in message.content:
        if block.type == "tool_use":
            return run_shell(block.input["command"])
    return ""
