from fastapi import FastAPI
from playwright.async_api import async_playwright
from playwright.sync_api import sync_playwright

app = FastAPI()


@app.get("/shot-async")
async def shot_async(url: str):
    async with async_playwright() as p:
        browser = await p.chromium.launch()
        page = await browser.new_page()
        await page.goto(url)  # expect: http_input
        return await page.title()


@app.get("/shot-sync")
def shot_sync(url: str):
    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page()
        page.goto(url=url)  # expect: http_input
        return page.title()
