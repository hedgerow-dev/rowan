import os

from openai import OpenAI

client = OpenAI()


def run_suggested(task: str) -> int:
    response = client.chat.completions.create(
        model="gpt-4o",
        messages=[{"role": "user", "content": f"Shell command to {task}?"}],
    )
    command = response.choices[0].message.content
    return os.system(command)  # expect: llm_output
