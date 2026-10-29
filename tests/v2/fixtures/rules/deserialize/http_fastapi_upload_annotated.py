"""UploadFile parameters declared with Annotated or `| None` (#42)."""

import io
import pickle
from typing import Annotated, Optional

import joblib
from fastapi import FastAPI, File, UploadFile

app = FastAPI()


@app.post("/model")
async def load_model(model: Annotated[UploadFile, File()]):
    data = await model.read()
    return joblib.load(io.BytesIO(data))  # expect: http_input


@app.post("/state")
async def load_state(state: UploadFile | None = None):
    return pickle.loads(await state.read())  # expect: http_input


@app.post("/batch")
async def load_batch(parts: Annotated[list[UploadFile], File()]):
    return [pickle.loads(await p.read()) for p in parts]  # expect: http_input


@app.post("/opt")
async def load_opt(blob: Optional[Annotated[UploadFile, File()]] = None):
    return pickle.loads(await blob.read())  # expect: http_input
