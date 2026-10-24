"""A model's reply returned as an HTML page. A prompt-injected reply can
carry a script into the page."""

from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from openai import OpenAI

app = FastAPI()
client = OpenAI()


@app.get("/summary")
def summary():
    reply = client.chat.completions.create(
        model="gpt-4o",
        messages=[{"role": "user", "content": "Summarise the latest tickets as HTML"}],
    )
    return HTMLResponse(reply.choices[0].message.content)  # expect: llm_output
