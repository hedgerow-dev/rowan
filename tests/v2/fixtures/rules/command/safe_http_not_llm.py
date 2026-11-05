"""HTTP calls that are not a model's reply: another API, embeddings, the repo's own
route, and an SMS API on /v1/messages."""

import os

import requests

OLLAMA = "http://localhost:11434"


def weather(city: str) -> None:
    r = requests.get(f"https://api.weather.example/v1/forecast?city={city}")
    os.system("notify " + r.json()["summary"])


def embed(text: str) -> None:
    r = requests.post(f"{OLLAMA}/api/embeddings", json={"model": "nomic", "prompt": text})
    os.system("store " + str(r.json()["embedding"][0]))


def own_route(text: str) -> None:
    # A client of the repo's own back end: its answer is that back end's.
    r = requests.post("/api/chat", json={"message": text})
    os.system(r.json()["reply"])


def sms(to: str, text: str) -> None:
    r = requests.post("https://api.nexmo.com/v1/messages", json={"to": to, "text": text})
    os.system("log " + r.json()["message_uuid"])
