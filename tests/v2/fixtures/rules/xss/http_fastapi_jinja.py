"""FastAPI's HTMLResponse sends its content as text/html, and a Jinja
environment with autoescaping off renders input into an .html page raw."""

import jinja2
from fastapi import FastAPI
from fastapi.responses import HTMLResponse

app = FastAPI()
env = jinja2.Environment(loader=jinja2.FileSystemLoader("templates"))


@app.get("/welcome")
def welcome(name: str):
    return HTMLResponse(f"<h1>Welcome {name}</h1>")  # expect: http_input


@app.get("/page")
async def page(title: str):
    return HTMLResponse(content=title)  # expect: http_input


@app.get("/card")
def card(user: str):
    page = env.get_template("card.html").render(user=user)  # expect: http_input
    return HTMLResponse(page)  # expect: http_input


@app.get("/raw")
def raw(note: str):
    plain = jinja2.Environment(autoescape=False)
    return plain.get_template("note.html").render(note=note)  # expect: http_input
