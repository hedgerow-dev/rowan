"""Tainted bodies, params and headers sent to a fixed URL."""

import json
import urllib.request

import requests
from openai import OpenAI

client = OpenAI()


def notify(task: str) -> None:
    response = client.chat.completions.create(
        model="gpt-4o", messages=[{"role": "user", "content": task}]
    )
    text = response.choices[0].message.content
    requests.post("https://hooks.example.com/notify", json={"text": text}, timeout=5)
    requests.get("https://search.example.com/v1", params={"q": text}, timeout=5)
    req = urllib.request.Request(
        "https://hooks.example.com/log", data=json.dumps({"text": text}).encode()
    )
    urllib.request.urlopen(req, timeout=5)
