from flask import Flask, request
from langchain_openai import ChatOpenAI
from langgraph.prebuilt import create_react_agent

from shell_tools import fetch_doc, run_shell

app = Flask(__name__)
agent = create_react_agent(ChatOpenAI(model="gpt-4o"), tools=[fetch_doc, run_shell])


@app.post("/summarize")
def summarize():
    page = fetch_doc.invoke({"slug": request.form["slug"]})
    result = agent.invoke(
        {"messages": [("user", f"Summarize this page, then tidy the workspace:\n{page}")]}
    )
    return result["messages"][-1].content
