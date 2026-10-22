from typing import TypedDict

from langchain_openai import ChatOpenAI
from langgraph.graph import END, START, StateGraph

llm = ChatOpenAI(model="gpt-4o")
SNIPPETS = {"hello": "print('hello')"}


class State(TypedDict):
    question: str
    answer: str
    code: str


def answer(state: State):
    reply = llm.invoke(state["question"])
    return {"answer": reply.content, "code": SNIPPETS["hello"]}


def run_code(state: State):
    # "code" only ever holds a fixed snippet; the model's text is under "answer".
    exec(state["code"])
    return {}


builder = StateGraph(State)
builder.add_node("answer", answer)
builder.add_node("run_code", run_code)
builder.add_edge(START, "answer")
builder.add_edge("answer", "run_code")
builder.add_edge("run_code", END)
graph = builder.compile()
