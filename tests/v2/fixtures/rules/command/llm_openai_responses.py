import os
import subprocess

from openai import AsyncOpenAI, OpenAI

client = OpenAI()


def run_suggested(task: str) -> int:
    response = client.responses.create(model="gpt-5", input=f"Shell command to {task}?")
    return os.system(response.output_text)  # expect: llm_output


async def run_first_item(request_data: dict) -> None:
    # letta's shape: the client is built in the same function and the request
    # is passed as **kwargs, so there is no model= to key on.
    aclient = AsyncOpenAI(api_key="sk-test")
    resp = await aclient.responses.create(**request_data)
    text = resp.output[0].content[0].text
    subprocess.run(text, shell=True)  # expect: llm_output


class Assistant:
    def __init__(self) -> None:
        self.llm = OpenAI()

    def act(self, task: str) -> None:
        resp = self.llm.responses.create(model="gpt-5", input=task)
        os.system(resp.output_text)  # expect: llm_output
