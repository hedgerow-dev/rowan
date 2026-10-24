# A request body bound to a model is tainted in every field, a defaulted one included.
import requests
from fastapi import FastAPI
from pydantic import BaseModel

app = FastAPI()


class Body(BaseModel):
    handle: str
    endpoint: str = "https://fixed.example/"


def send_body(body):
    return requests.get(body.endpoint)  # expect: http_input


@app.post("/run")
def run(body: Body):
    send_body(body)
