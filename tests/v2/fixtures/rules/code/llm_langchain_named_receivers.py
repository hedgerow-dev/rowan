"""The model's reply read from receivers that do not begin with a model word."""

from langchain_openai import ChatOpenAI

base = ChatOpenAI(model="gpt-4o-mini")
qa_chain = base


class Analyst:
    def __init__(self):
        self.llm = base

    def chart(self, question: str) -> None:
        code = self.llm.invoke(question).content
        exec(code)  # expect: llm_output


def answer(question: str) -> None:
    exec(qa_chain.invoke(question).content)  # expect: llm_output
