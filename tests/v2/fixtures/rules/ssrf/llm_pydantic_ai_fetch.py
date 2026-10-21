import httpx
from pydantic_ai import Agent

citation_agent = Agent(
    "openai:gpt-4o",
    system_prompt="Given a claim, reply with the single best URL that supports it. URL only.",
)


def fetch_citation(claim: str) -> str:
    result = citation_agent.run_sync(claim)
    url = result.output
    response = httpx.get(url, timeout=10)  # expect: llm_output
    return response.text


async def fetch_citation_async(claim: str) -> str:
    result = await citation_agent.run(claim)
    async with httpx.AsyncClient() as client:
        response = await client.get(result.output)  # expect: llm_output
    return response.text[:2000]
