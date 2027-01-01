import anyio
from fastapi import FastAPI

app = FastAPI()


@app.get("/run-safe")
async def run_safe(arg: str):
    await anyio.run_process(["ls", arg])
    await anyio.open_process(("cat", arg))
    return "ok"
