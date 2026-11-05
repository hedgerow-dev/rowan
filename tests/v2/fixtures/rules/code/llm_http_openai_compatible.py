"""A vLLM-style OpenAI-compatible server called over HTTP, its text evaluated."""

import requests

VLLM = "http://vllm:8000"


def compute(question: str) -> object:
    r = requests.post(f"{VLLM}/v1/completions", json={"prompt": question, "max_tokens": 64})
    return eval(r.json()["choices"][0]["text"])  # expect: llm_output


def respond(question: str) -> object:
    r = requests.post(f"{VLLM}/v1/responses", json={"input": question})
    return eval(r.json()["output_text"])  # expect: llm_output
