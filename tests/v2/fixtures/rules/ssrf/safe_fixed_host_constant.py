"""The scheme and host come from a module constant."""

import httpx

from langchain_core.tools import tool

API_BASE = "https://api.weather.example"
FORECAST = "https://api.weather.example/forecast?city="


@tool
def weather(city: str) -> str:
    """Current weather for a city."""
    return httpx.get(f"{API_BASE}/current/{city}").text


@tool
def forecast(city: str) -> str:
    """Forecast for a city."""
    return httpx.get(FORECAST + city).text
