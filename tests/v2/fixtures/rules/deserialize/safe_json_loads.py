import json

from fastapi import FastAPI, UploadFile
from langchain_core.tools import tool

app = FastAPI()


@app.post("/predict")
async def predict(features: UploadFile):
    data = json.loads(await features.read())
    return {"count": len(data)}


@tool
def parse(payload: str) -> str:
    """Parse a JSON payload."""
    return str(json.loads(payload).get("name"))
