import subprocess

import anthropic

client = anthropic.Anthropic()


def fix_build(log: str) -> None:
    with client.messages.stream(
        model="claude-sonnet-4-5",
        max_tokens=512,
        messages=[{"role": "user", "content": "Command to fix this build:\n" + log}],
    ) as stream:
        cmd = stream.get_final_text()
    subprocess.run(cmd, shell=True)  # expect: llm_output


def fix_build_streamed(log: str) -> None:
    # llmware's shape: anthropic.Client built in the function, text read
    # piece by piece from text_stream.
    llm = anthropic.Client(api_key="sk-test")
    cmd = ""
    with llm.messages.stream(max_tokens=512, messages=[], model="claude-sonnet-4-5") as stream:
        for text in stream.text_stream:
            cmd += text
    subprocess.run(cmd, shell=True)  # expect: llm_output
