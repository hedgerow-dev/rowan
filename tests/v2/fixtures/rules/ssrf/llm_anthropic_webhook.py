import json

import anthropic
import httpx

client = anthropic.Anthropic()


def route_alert(alert: str) -> None:
    message = client.messages.create(
        model="claude-sonnet-4-5",
        max_tokens=256,
        messages=[{"role": "user", "content": "Pick the webhook for: " + alert}],
    )
    choice = json.loads(message.content[0].text)
    httpx.post(choice["webhook"], json={"alert": alert})  # expect: llm_output
