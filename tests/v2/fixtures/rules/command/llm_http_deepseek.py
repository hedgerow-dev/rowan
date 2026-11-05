"""DeepSeek's chat API called with httpx, and through the OpenAI SDK
(docs/v2/llm-http-sources.md)."""

import os
import subprocess

import httpx
from openai import OpenAI

DEEPSEEK = "https://api.deepseek.com"


def ask(task: str, key: str) -> None:
    r = httpx.post(
        "https://api.deepseek.com/chat/completions",
        headers={"Authorization": f"Bearer {key}"},
        json={"model": "deepseek-v4-pro", "messages": [{"role": "user", "content": task}]},
    )
    reply = r.json()["choices"][0]["message"]
    subprocess.run(reply["content"], shell=True)  # expect: llm_output
    os.system(reply["reasoning_content"])  # expect: llm_output


async def ask_async(task: str, base: str) -> None:
    url = f"{base}/chat/completions"
    async with httpx.AsyncClient() as client:
        r = await client.post(url, json={"messages": [{"role": "user", "content": task}]})
    os.system(r.json()["choices"][0]["message"]["content"])  # expect: llm_output


def azure_style(task: str, base: str, version: str) -> None:
    client = httpx.Client()
    r = client.post(f"{base}/chat/completions?api-version={version}", json={"prompt": task})
    os.system(r.json()["choices"][0]["message"]["content"])  # expect: llm_output


def fim(prefix: str) -> None:
    r = httpx.post(DEEPSEEK + "/beta/completions", json={"prompt": prefix})
    os.system(r.json()["choices"][0]["text"])  # expect: llm_output


def via_sdk(task: str) -> None:
    # Already covered by py-openai-chat-completion: any OpenAI client, any base_url.
    client = OpenAI(base_url="https://api.deepseek.com", api_key="unused")
    out = client.chat.completions.create(
        model="deepseek-v4-pro", messages=[{"role": "user", "content": task}]
    )
    os.system(out.choices[0].message.content)  # expect: llm_output
