from typing import TypedDict

from langchain_openai import ChatOpenAI
from langgraph.graph import END, START, StateGraph

llm = ChatOpenAI(model="gpt-4o")


class State(TypedDict):
    question: str
    code: str


def write_code(state: State):
    reply = llm.invoke(f"Write Python that answers: {state['question']}")
    return {"code": reply.content}


def run_code(state: State):
    exec(state["code"])  # expect: store
    return {}


builder = StateGraph(State)
builder.add_node("write_code", write_code)
builder.add_node("run_code", run_code)
builder.add_edge(START, "write_code")
builder.add_edge("write_code", "run_code")
builder.add_edge("run_code", END)
graph = builder.compile()
