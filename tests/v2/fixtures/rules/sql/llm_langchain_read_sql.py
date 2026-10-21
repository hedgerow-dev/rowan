import pandas as pd
from langchain_openai import ChatOpenAI
from sqlalchemy import create_engine

engine = create_engine("postgresql://localhost/warehouse")
llm = ChatOpenAI(model="gpt-4o")


def report(question: str):
    query = llm.invoke(f"Postgres query answering: {question}").content
    return pd.read_sql(query, engine)  # expect: llm_output
