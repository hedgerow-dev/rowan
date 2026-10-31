from flask import Flask, request

app = Flask(__name__)


@app.post("/probes")
async def run_probe_route(session):
    await session.call_tool("run_probe", {"host": request.form["host"], "count": 1})
    return {"dispatched": True}
