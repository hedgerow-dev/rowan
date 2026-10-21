from llama_index.tools.code_interpreter import CodeInterpreterToolSpec
from openai import OpenAI

client = OpenAI()


def solve(task: str) -> str:
    response = client.chat.completions.create(
        model="gpt-4o", messages=[{"role": "user", "content": f"Python script to {task}"}]
    )
    script = response.choices[0].message.content
    return CodeInterpreterToolSpec().code_interpreter(script)  # expect: llm_output
