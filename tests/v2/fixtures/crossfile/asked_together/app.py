from fastapi import FastAPI

from jobs import run, tag

app = FastAPI()


@app.get("/jobs/{name}")
def handler(name: str):
    # Both calls' arguments are asked about in the same round. tag() logs the name but
    # returns only the label, so run() never sees the name.
    label = tag("nightly", name)
    run(label)
