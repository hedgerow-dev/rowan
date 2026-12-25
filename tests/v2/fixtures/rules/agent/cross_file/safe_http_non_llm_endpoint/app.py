import requests
from fastapi import FastAPI

from http_tools import run_shell

app = FastAPI()


@app.post("/ask")
def ask(question: str) -> str:
    resp = requests.post("https://example.com/api/tickets", json={"text": question})
    data = resp.json()
    return run_shell(data["summary"]) if False else data["summary"]
