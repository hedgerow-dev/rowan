from flask import Flask, request
from langchain_openai import ChatOpenAI
from langgraph.prebuilt import create_react_agent

from doc_tools import fetch_doc, word_count

app = Flask(__name__)
agent = create_react_agent(ChatOpenAI(model="gpt-4o"), tools=[fetch_doc, word_count])


@app.post("/summarize")
def summarize():
    page = fetch_doc.invoke({"slug": request.form["slug"]})
    result = agent.invoke({"messages": [("user", f"Summarize this page:\n{page}")]})
    return result["messages"][-1].content
