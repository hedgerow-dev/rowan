"""The agent is held under names that do not begin with a model word: an attribute
of self and a variable with a prefix."""

from flask import Flask, request
from langchain_openai import ChatOpenAI
from langgraph.prebuilt import create_react_agent

from desk_tools import run_shell

app = Flask(__name__)
support_agent = create_react_agent(ChatOpenAI(model="gpt-4o"), tools=[run_shell])


class Desk:
    def __init__(self):
        self.agent = support_agent

    def ask(self, question: str) -> str:
        result = self.agent.invoke({"messages": [("user", question)]})
        return result["messages"][-1].content


@app.post("/ask")
def ask():
    return Desk().ask(request.form["question"])


@app.post("/ask-direct")
def ask_direct():
    result = support_agent.invoke({"messages": [("user", request.form["question"])]})
    return result["messages"][-1].content
