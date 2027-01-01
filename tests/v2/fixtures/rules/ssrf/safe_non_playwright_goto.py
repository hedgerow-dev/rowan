"""Non-Playwright .goto() calls are safe even with user input."""

from fastapi import FastAPI

app = FastAPI()


class CustomNavigator:
    def goto(self, target: str) -> str:
        return target


@app.get("/non-playwright")
def non_playwright(target: str):
    nav = CustomNavigator()
    return nav.goto(target)
