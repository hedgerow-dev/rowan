"""Ollama's REST API called with requests: local, remote and cloud, chat and generate,
whole and streamed (docs/v2/llm-http-sources.md)."""

import json
import os
import subprocess

import requests

OLLAMA = "http://localhost:11434"


class Config:
    LLM_OLLAMA_URL = "http://localhost:11434"


def chat(task: str) -> None:
    # The Langfail benchmark agents' shape: the base URL in a config class.
    payload = {"model": "llama3", "messages": [{"role": "user", "content": task}], "stream": False}
    resp = requests.post(f"{Config.LLM_OLLAMA_URL}/api/chat", json=payload, timeout=120)
    os.system(resp.json()["message"]["content"])  # expect: llm_output


def generate(task: str) -> None:
    resp = requests.post(OLLAMA + "/api/generate", json={"model": "llama3", "prompt": task})
    subprocess.run(resp.json()["response"], shell=True)  # expect: llm_output


def remote(task: str) -> None:
    r = requests.post("http://gpu-box:11434/api/chat", json={"model": "llama3", "prompt": task})
    os.system(r.json()["message"]["content"])  # expect: llm_output


def streamed(task: str) -> None:
    r = requests.post(f"{OLLAMA}/api/chat", json={"model": "llama3", "prompt": task}, stream=True)
    for line in r.iter_lines():
        part = json.loads(line)
        os.system(part["message"]["content"])  # expect: llm_output


def cloud(task: str, key: str) -> None:
    session = requests.Session()
    url = "https://ollama.com/api/chat"
    r = session.post(url, headers={"Authorization": f"Bearer {key}"}, json={"prompt": task})
    os.system(r.json()["message"]["content"])  # expect: llm_output
