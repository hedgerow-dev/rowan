import os
import subprocess

from openai import OpenAI

client = OpenAI()


def status(task: str) -> str:
    response = client.chat.completions.create(
        model="gpt-4o", messages=[{"role": "user", "content": task}]
    )
    summary = response.choices[0].message.content
    os.system("uptime")
    subprocess.run("df -h", shell=True)
    return summary
