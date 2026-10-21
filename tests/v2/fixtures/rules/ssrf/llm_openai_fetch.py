import requests
from openai import OpenAI

client = OpenAI()


def research(topic: str) -> str:
    response = client.chat.completions.create(
        model="gpt-4o",
        messages=[{"role": "user", "content": f"Best source URL about {topic}?"}],
    )
    url = response.choices[0].message.content.strip()
    return requests.get(url, timeout=10).text  # expect: llm_output
