"""The model writes a Jinja email template that the app then compiles. A
prompt-injected reply carries `{{ ...__globals__... }}` straight into Jinja."""

import jinja2
from openai import OpenAI

client = OpenAI()


def draft_email(topic: str, customer: dict) -> str:
    reply = client.chat.completions.create(
        model="gpt-4o",
        messages=[{"role": "user", "content": f"Write a Jinja email template about {topic}"}],
    )
    source = reply.choices[0].message.content
    return jinja2.Template(source).render(customer=customer)  # expect: llm_output
