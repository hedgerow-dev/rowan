import subprocess

import anthropic

client = anthropic.Anthropic()


def run_agent(task: str) -> None:
    message = client.messages.create(
        model="claude-sonnet-4-5",
        max_tokens=1024,
        tools=[{"name": "shell", "input_schema": {"type": "object"}}],
        messages=[{"role": "user", "content": task}],
    )
    for block in message.content:
        if block.type == "tool_use":
            subprocess.run(block.input["cmd"], shell=True)  # expect: llm_output
