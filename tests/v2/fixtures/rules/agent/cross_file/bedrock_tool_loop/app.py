import boto3
from fastapi import FastAPI

from bedrock_tools import run_shell

app = FastAPI()
bedrock = boto3.client("bedrock-runtime")


@app.post("/ask")
def ask(question: str) -> str:
    resp = bedrock.converse(
        modelId="anthropic.claude-3-haiku",
        messages=[{"role": "user", "content": [{"text": question}]}],
        toolConfig={"tools": []},
    )
    for block in resp["output"]["message"]["content"]:
        if "toolUse" in block:
            return run_shell(block["toolUse"]["input"]["command"])
    return ""
