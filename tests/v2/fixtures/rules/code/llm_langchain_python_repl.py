from langchain_experimental.tools import PythonAstREPLTool
from langchain_experimental.utilities import PythonREPL
from langchain_openai import ChatOpenAI

llm = ChatOpenAI(model="gpt-4o")
repl = PythonREPL()


def analyze(question: str) -> str:
    code = llm.invoke(f"Write Python that answers: {question}").content
    return repl.run(code)  # expect: llm_output


def analyze_df(df, question: str) -> str:
    tool = PythonAstREPLTool(locals={"df": df})
    answer = llm.invoke(question)
    return tool.invoke(answer.content)  # expect: llm_output
