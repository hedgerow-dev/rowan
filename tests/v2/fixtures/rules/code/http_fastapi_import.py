import importlib

from fastapi import FastAPI, Request

app = FastAPI()


@app.get("/export/{fmt}")
def export(fmt: str):
    exporter = importlib.import_module(f"app.exporters.{fmt}")  # expect: http_input
    return exporter.run()


@app.post("/plugins")
async def load_plugin(request: Request):
    data = await request.json()
    plugin = __import__(data["module"])  # expect: http_input
    return {"loaded": plugin.__name__}
