"""The model's reply read from receivers that do not begin with a model word."""

from langchain_core.prompts import ChatPromptTemplate
from langchain_openai import ChatOpenAI

base = ChatOpenAI(model="gpt-4o-mini")
qa_chain = base
prompt = ChatPromptTemplate.from_template("{question}")


class Analyst:
    def __init__(self):
        self.llm = base
        self.summarizer = ChatOpenAI(model="gpt-4o-mini")

    def chart(self, question: str) -> None:
        code = self.llm.invoke(question).content
        exec(code)  # expect: llm_output

    def summarize(self, question: str) -> None:
        exec(self.summarizer.invoke(question).content)  # expect: llm_output


def answer(question: str) -> None:
    exec(qa_chain.invoke(question).content)  # expect: llm_output


def piped(question: str) -> None:
    pipeline = prompt | base
    exec(pipeline.invoke({"question": question}).content)  # expect: llm_output
