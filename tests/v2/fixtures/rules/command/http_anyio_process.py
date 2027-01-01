import anyio
from fastapi import FastAPI

app = FastAPI()


@app.get("/run")
async def run_cmd(arg: str):
    await anyio.run_process(f"ls {arg}")  # expect: http_input
    await anyio.open_process(f"cat {arg}")  # expect: http_input
    return "ok"
