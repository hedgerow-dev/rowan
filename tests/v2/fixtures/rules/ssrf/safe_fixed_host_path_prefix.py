"""The constant base URL carries a path prefix after its host."""

import httpx

from langchain_core.tools import tool

API_BASE = "https://api.weather.example/v4"


@tool
def weather(city: str) -> str:
    """Current weather for a city."""
    return httpx.get(f"{API_BASE}/current/{city}").text
