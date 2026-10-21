import subprocess

import anthropic

client = anthropic.Anthropic()


def fix_build(log: str) -> str:
    message = client.messages.create(
        model="claude-sonnet-4-5",
        max_tokens=512,
        messages=[{"role": "user", "content": "Command to fix this build:\n" + log}],
    )
    cmd = message.content[0].text.strip()
    return subprocess.check_output(cmd, shell=True, text=True)  # expect: llm_output
