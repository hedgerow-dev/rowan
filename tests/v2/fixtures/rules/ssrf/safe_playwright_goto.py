"""Constant-host Playwright navigation is safe."""

from fastapi import FastAPI
from playwright.sync_api import sync_playwright

app = FastAPI()


@app.get("/fixed")
def fixed(uid: str):
    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page()
        page.goto(f"https://example.com/users/{uid}")
        return page.title()

