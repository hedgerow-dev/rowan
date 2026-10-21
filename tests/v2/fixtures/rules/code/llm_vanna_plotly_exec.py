"""The Vanna.ai shape (CVE-2024-5565): the model writes Plotly code for a
chart and the app runs it with exec."""

import pandas as pd
import plotly.express as px
from openai import OpenAI

client = OpenAI()


def chart(question: str, df: pd.DataFrame):
    response = client.chat.completions.create(
        model="gpt-4o",
        messages=[
            {"role": "system", "content": "Write Plotly code that builds `fig` from `df`."},
            {"role": "user", "content": question},
        ],
    )
    plotly_code = response.choices[0].message.content
    scope = {"df": df, "px": px}
    exec(plotly_code, scope)  # expect: llm_output
    return scope.get("fig")
