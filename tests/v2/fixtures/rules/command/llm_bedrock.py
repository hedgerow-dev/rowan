import json
import os

import boto3

bedrock = boto3.client("bedrock-runtime", region_name="us-east-1")


def suggest(task: str) -> None:
    response = bedrock.converse(
        modelId="anthropic.claude-3-haiku", messages=[{"role": "user", "content": [{"text": task}]}]
    )
    os.system(response["output"]["message"]["content"][0]["text"])  # expect: llm_output


def suggest_raw(task: str) -> None:
    runtime = boto3.client(service_name="bedrock-runtime")
    response = runtime.invoke_model(modelId="meta.llama3", body=json.dumps({"prompt": task}))
    body = json.loads(response["body"].read())
    os.system(body["generation"])  # expect: llm_output
