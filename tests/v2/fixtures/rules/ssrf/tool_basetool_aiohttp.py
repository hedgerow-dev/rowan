import aiohttp

from langchain_core.tools import BaseTool


class FetchTool(BaseTool):
    name: str = "fetch_json"
    description: str = "Fetch JSON from an API endpoint."

    def _run(self, endpoint: str) -> str:
        raise NotImplementedError

    async def _arun(self, endpoint: str) -> str:
        async with aiohttp.ClientSession() as session:
            async with session.get(endpoint) as resp:  # expect: tool_param
                return await resp.text()
