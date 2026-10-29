import os
import subprocess

import litellm
from litellm import acompletion


def suggest(task: str) -> None:
    response = litellm.completion(model="ollama/llama3", messages=[{"role": "user", "content": task}])
    os.system(response.choices[0].message.content)  # expect: llm_output


async def suggest_async(params: dict) -> None:
    response = await acompletion(**params)
    subprocess.run(response.choices[0].message.content, shell=True)  # expect: llm_output
