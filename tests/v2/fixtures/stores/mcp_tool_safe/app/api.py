from flask import Flask, request

app = Flask(__name__)


@app.post("/probes")
async def run_probe_route(session):
    await session.call_tool("probes.run", arguments={"count": 1, "label": request.form["label"]})
    return {"dispatched": True}
