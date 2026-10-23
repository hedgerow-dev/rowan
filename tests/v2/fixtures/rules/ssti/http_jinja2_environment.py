"""A FastAPI email-preview endpoint. The template body comes from the client
and is compiled with a plain Jinja Environment."""

import jinja2
from fastapi import FastAPI
from jinja2 import Environment, Template

app = FastAPI()
ENV = Environment(autoescape=True)


@app.get("/preview")
def preview(body: str):
    return {"html": ENV.from_string(body).render(user="demo")}  # expect: http_input


@app.get("/subject")
def subject(line: str):
    return {"subject": Template(line).render()}  # expect: http_input


@app.get("/inline")
async def inline(source: str):
    return {"out": jinja2.Environment().from_string(source).render()}  # expect: http_input
