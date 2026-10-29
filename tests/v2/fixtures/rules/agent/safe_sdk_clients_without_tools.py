"""Untrusted text reaches each client's prompt, but the model has no tools and
its reply is only returned: no privileged second half, so no finding."""

import anthropic
import boto3
import cohere
import litellm
import ollama
from fastapi import FastAPI
from google import genai
from openai import OpenAI

app = FastAPI()
oai = OpenAI()
claude = anthropic.Anthropic()
gem = genai.Client()
bedrock = boto3.client("bedrock-runtime")
co = cohere.ClientV2()


@app.post("/responses")
def responses(q: str) -> str:
    return oai.responses.create(model="gpt-5", input=q).output_text


@app.post("/stream")
def stream(q: str) -> str:
    with claude.messages.stream(model="claude-sonnet-4-5", max_tokens=256, messages=[{"role": "user", "content": q}]) as s:
        return s.get_final_text()


@app.post("/litellm")
def lite(q: str) -> str:
    return litellm.completion(model="gpt-4o", messages=[{"role": "user", "content": q}]).choices[0].message.content


@app.post("/ollama")
def local(q: str) -> str:
    return ollama.generate(model="llama3.1", prompt=q).response


@app.post("/gemini")
def gemini(q: str) -> str:
    return gem.models.generate_content(model="gemini-2.5-flash", contents=q).text


@app.post("/bedrock")
def converse(q: str) -> str:
    resp = bedrock.converse(modelId="m", messages=[{"role": "user", "content": [{"text": q}]}])
    return resp["output"]["message"]["content"][0]["text"]


@app.post("/cohere")
def chat(q: str) -> str:
    return co.chat(model="command-a-03-2025", messages=[{"role": "user", "content": q}]).message.content[0].text
