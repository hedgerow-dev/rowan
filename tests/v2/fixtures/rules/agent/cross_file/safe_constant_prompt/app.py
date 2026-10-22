from flask import Flask, request
from langchain_openai import ChatOpenAI
from langgraph.prebuilt import create_react_agent

from report_tools import run_shell

app = Flask(__name__)
agent = create_react_agent(ChatOpenAI(model="gpt-4o"), tools=[run_shell])


@app.post("/report")
def report():
    requester = request.form["name"]
    result = agent.invoke({"messages": [("user", "Report the disk usage of /var/log.")]})
    return f"Report for {requester}: {result['messages'][-1].content}"
