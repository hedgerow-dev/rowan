from langchain_openai import ChatOpenAI
from langgraph.graph import END, START, StateGraph

llm = ChatOpenAI(model="gpt-4o")
SLOT = "code"


def write_code(state):
    reply = llm.invoke(state["question"])
    return {"code": reply.content}


def run_slot(state):
    # The key is a variable, so which write this reads cannot be told from the code.
    exec(state[SLOT])  # expect: store
    return {}


builder = StateGraph(dict)
builder.add_node("write_code", write_code)
builder.add_node("run_slot", run_slot)
builder.add_edge(START, "write_code")
builder.add_edge("write_code", "run_slot")
builder.add_edge("run_slot", END)
graph = builder.compile()
