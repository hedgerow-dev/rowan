from flask import Flask, request
from langchain_openai import ChatOpenAI
from langgraph.prebuilt import create_react_agent

from quoted_tools import run_shell

app = Flask(__name__)
agent = create_react_agent(ChatOpenAI(model="gpt-4o"), tools=[run_shell])


@app.post("/summarize")
def summarize():
    page = request.form["page"]
    result = agent.invoke({"messages": [("user", f"Summarize this page:\n{page}")]})
    return result["messages"][-1].content
