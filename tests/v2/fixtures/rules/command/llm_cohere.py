import os

import cohere

co = cohere.ClientV2()


def suggest(task: str) -> None:
    response = co.chat(model="command-a-03-2025", messages=[{"role": "user", "content": task}])
    os.system(response.message.content[0].text)  # expect: llm_output


def suggest_v1(task: str) -> None:
    legacy = cohere.Client(api_key="test")
    response = legacy.chat(message=task)
    os.system(response.text)  # expect: llm_output
