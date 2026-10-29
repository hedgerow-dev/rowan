"""`.chat` and `.generate` on objects that are not ollama or Cohere clients."""

import os

from slack_bot import Client
from reports import generator


class Bot:
    def __init__(self) -> None:
        self.client = Client(token="xoxb-test")

    def relay(self, text: str) -> None:
        # A chat-service client: chat() posts a message and returns its id.
        sent = self.client.chat(channel="ops", messages=[text])
        os.system("logger " + sent["message"]["content"])


def build(name: str) -> None:
    out = generator.generate(model="pdf", prompt=name)
    os.system("open " + out.response)
