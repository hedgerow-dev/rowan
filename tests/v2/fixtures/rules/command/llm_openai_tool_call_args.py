import json
import subprocess

from openai import OpenAI

client = OpenAI()


def run_agent(task: str) -> None:
    response = client.chat.completions.create(
        model="gpt-4o",
        messages=[{"role": "user", "content": task}],
        tools=[{"type": "function", "function": {"name": "shell"}}],
    )
    for call in response.choices[0].message.tool_calls or []:
        args = json.loads(call.function.arguments)
        subprocess.run(args["cmd"], shell=True)  # expect: llm_output
