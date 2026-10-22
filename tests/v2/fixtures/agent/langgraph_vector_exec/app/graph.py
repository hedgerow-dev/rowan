from typing import TypedDict

from langchain_openai import ChatOpenAI
from langgraph.graph import END, START, StateGraph
from langgraph.prebuilt import ToolNode

from app.exec_tools import run_python
from app.kb import docs

llm = ChatOpenAI(model="gpt-4o").bind_tools([run_python])


class State(TypedDict):
    question: str
    messages: list


def answer(state: State):
    hits = docs.query(query_texts=[state["question"]], n_results=3)
    notes = "\n".join(hits["documents"][0])
    reply = llm.invoke([("system", f"Answer from these notes:\n{notes}"), ("user", state["question"])])
    return {"messages": [reply]}


builder = StateGraph(State)
builder.add_node("answer", answer)
builder.add_node("tools", ToolNode([run_python]))
builder.add_edge(START, "answer")
builder.add_edge("answer", "tools")
builder.add_edge("tools", END)
graph = builder.compile()
