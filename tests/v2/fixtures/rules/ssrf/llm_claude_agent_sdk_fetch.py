import httpx
import requests
from claude_agent_sdk import ClaudeAgentOptions, ClaudeSDKClient, ResultMessage, query

OPTIONS = ClaudeAgentOptions(system_prompt="Reply with the one URL that answers the question.")


async def lookup(question: str) -> str:
    url = ""
    async for message in query(prompt=question, options=OPTIONS):
        if isinstance(message, ResultMessage):
            url = message.result or ""
    return requests.get(url, timeout=10).text  # expect: llm_output


async def lookup_with_client(question: str) -> str:
    url = ""
    async with ClaudeSDKClient(options=OPTIONS) as client:
        await client.query(question)
        async for message in client.receive_response():
            if isinstance(message, ResultMessage):
                url = message.result or ""
    return httpx.get(url, timeout=10).text  # expect: llm_output
