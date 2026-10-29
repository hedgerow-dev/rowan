from fastapi import FastAPI
from google import genai

from google_genai_tools import run_shell

app = FastAPI()
client = genai.Client()


@app.post("/ask")
def ask(question: str) -> str:
    resp = client.models.generate_content(model="gemini-2.5-flash", contents=question)
    for call in resp.function_calls or []:
        return run_shell(call.args["command"])
    return resp.text
