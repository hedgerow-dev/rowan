import os
import subprocess

import ollama
from ollama import AsyncClient, Client


def chat(task: str) -> None:
    reply = ollama.chat(model="llama3", messages=[{"role": "user", "content": task}])
    os.system(reply["message"]["content"])  # expect: llm_output


def generate(task: str) -> None:
    reply = ollama.generate(model="llama3", prompt=task)
    os.system(reply.response)  # expect: llm_output


async def chat_async(task: str) -> None:
    client = AsyncClient(host="http://localhost:11434")
    reply = await client.chat(model="llama3", messages=[{"role": "user", "content": task}])
    subprocess.run(reply.message.content, shell=True)  # expect: llm_output


class OllamaChat:
    # ragflow's shape: the client is built in __init__ and used in a method.
    def __init__(self, base_url: str) -> None:
        self.client = Client(host=base_url)

    def run(self, history: list) -> None:
        response = self.client.chat(model="llama3", messages=history)
        os.system(response["message"]["content"])  # expect: llm_output

    def describe(self, prompt: str) -> None:
        response = self.client.generate(model="llava", prompt=prompt)
        os.system(response["response"])  # expect: llm_output
