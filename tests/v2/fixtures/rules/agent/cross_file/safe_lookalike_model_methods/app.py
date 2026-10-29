"""An agent framework that is none of the SDK clients, whose agent has a
privileged tool and same-named methods (chat, generate, completion, converse,
generate_content, invoke_model). The prompt sinks are import-qualified, so
none of these is a model call of a known client."""

from botkit import Agent
from fastapi import FastAPI

from botkit_tools import run_shell

app = FastAPI()
bot = Agent(tools=[run_shell])


@app.post("/chat")
def chat(q: str) -> str:
    return bot.chat(model="m", messages=[{"role": "user", "content": q}])


@app.post("/generate")
def generate(q: str) -> str:
    return bot.generate(model="m", prompt=q)


@app.post("/completion")
def completion(q: str) -> str:
    return bot.completion(model="m", messages=[q])


@app.post("/converse")
def converse(q: str) -> str:
    return bot.converse(modelId="m", messages=[q])


@app.post("/content")
def content(q: str) -> str:
    return bot.models.generate_content(model="m", contents=q)


@app.post("/invoke")
def invoke_model(q: str) -> str:
    return bot.invoke_model(modelId="m", body=q)
