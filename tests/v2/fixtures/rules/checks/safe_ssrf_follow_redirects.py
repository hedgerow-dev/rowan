import httpx


async def fetch_page(url: str) -> str:
    async with httpx.AsyncClient() as client:
        resp = await client.get(url, follow_redirects=False)
        return resp.text


async def fetch_fixed() -> str:
    async with httpx.AsyncClient() as client:
        resp = await client.get("https://example.com/ok", follow_redirects=True)
        return resp.text
