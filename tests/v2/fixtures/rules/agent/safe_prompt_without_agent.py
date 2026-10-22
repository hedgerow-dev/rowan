from flask import Flask, request
from langchain_openai import ChatOpenAI

app = Flask(__name__)
llm = ChatOpenAI(model="gpt-4o")


@app.post("/summarize")
def summarize():
    page = request.form["page"]
    return llm.invoke(f"Summarize this page:\n{page}").content
