import requests

TOOLS = [{"name": "status", "description": "Service status.", "parameters": {"type": "object"}}]


def status(region: str) -> str:
    return requests.get("https://status.example.com/api", params={"region": region}, timeout=5).text
