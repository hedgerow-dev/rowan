import httpx
from mcp.server import Server
from mcp.types import TextContent

server = Server("web")


@server.call_tool()
async def handle_call_tool(name: str, arguments: dict) -> list[TextContent]:
    if name == "fetch":
        async with httpx.AsyncClient() as client:
            response = await client.get(arguments["url"])  # expect: tool_param
        return [TextContent(type="text", text=response.text)]
    raise ValueError(name)
