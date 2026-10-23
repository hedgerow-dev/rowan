"""The model is asked for XML and its reply is parsed with entity expansion
on, so an injected DOCTYPE in the reply reads local files."""

from lxml import etree
from openai import OpenAI

client = OpenAI()
PARSER = etree.XMLParser(resolve_entities=True)


def extract(question: str) -> list[str]:
    reply = client.chat.completions.create(
        model="gpt-4o", messages=[{"role": "user", "content": question}]
    )
    xml = reply.choices[0].message.content
    root = etree.fromstring(xml.encode(), PARSER)  # expect: llm_output
    return [e.text for e in root]
