import ast
import json

from flask import Flask, request
from openai import OpenAI

app = Flask(__name__)
client = OpenAI()


def extract_numbers(text: str) -> list:
    response = client.chat.completions.create(
        model="gpt-4o", messages=[{"role": "user", "content": "Python list of the numbers in: " + text}]
    )
    return ast.literal_eval(response.choices[0].message.content)


@app.post("/settings")
def settings():
    raw = request.form["value"]
    value = ast.literal_eval(raw)
    return json.dumps({"value": value})
