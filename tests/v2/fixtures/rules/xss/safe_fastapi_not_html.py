"""FastAPI responses that are not HTML: a returned str is JSON-encoded. And
Jinja rendering with escaping on, or of a prompt that is not a page."""

import jinja2
from fastapi import FastAPI
from fastapi.responses import JSONResponse, PlainTextResponse

api = FastAPI()
safe_env = jinja2.Environment(autoescape=jinja2.select_autoescape())
prompts = jinja2.Environment(loader=jinja2.FileSystemLoader("prompts"))


@api.get("/hello")
def hello(name: str):
    return f"<b>{name}</b>"


@api.get("/json")
def as_json(name: str):
    return JSONResponse({"name": name})


@api.get("/text")
def as_text(name: str):
    return PlainTextResponse(f"<b>{name}</b>")


@api.get("/escaped")
def escaped(name: str):
    return safe_env.get_template("card.html").render(user=name)


@api.get("/prompt")
def prompt(question: str):
    return prompts.get_template("answer.txt").render(question=question)
