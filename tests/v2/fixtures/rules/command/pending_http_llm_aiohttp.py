"""Pending (docs/v2/llm-http-sources.md): aiohttp's `async with ... as resp`, and a URL
held entirely in another module's settings."""

import os

import aiohttp
import requests

from app import settings


async def proxy(task: str, url: str) -> None:
    async with aiohttp.ClientSession() as session:
        async with session.post(f"{url}/chat/completions", json={"prompt": task}) as resp:
            body = await resp.json()
    os.system(body["choices"][0]["message"]["content"])  # expect: llm_output


def configured(task: str) -> None:
    r = requests.post(settings.OLLAMA_CHAT_URL, json={"prompt": task})
    os.system(r.json()["message"]["content"])  # expect: llm_output
