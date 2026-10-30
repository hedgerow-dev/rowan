import asyncio

from fastapi import BackgroundTasks, FastAPI
from starlette.concurrency import run_in_threadpool

from jobs import Runner, run_cmd

app = FastAPI()


@app.post("/run")
async def run(cmd: str):
    # The library calls run_cmd(cmd) in a worker thread.
    await run_in_threadpool(run_cmd, cmd)


@app.post("/later")
def later(cmd: str, tasks: BackgroundTasks):
    tasks.add_task(Runner().go, cmd)


@app.post("/thread")
async def thread(cmd: str):
    await asyncio.to_thread(run_cmd, "uptime")
