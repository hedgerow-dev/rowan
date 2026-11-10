"""Models chosen by the request but loaded without their own code, and fixed installs."""

import subprocess
import sys

from fastapi import FastAPI
from transformers import AutoModel, AutoTokenizer

app = FastAPI()
ALLOWED = {"small": "org/small-model", "large": "org/large-model"}


@app.post("/models/load")
def load_model(name: str):
    model = AutoModel.from_pretrained(name)
    tokenizer = AutoTokenizer.from_pretrained(name, trust_remote_code=False)
    return {"loaded": model.config.model_type, "vocab": tokenizer.vocab_size}


@app.post("/models/pick")
def pick(size: str):
    model = AutoModel.from_pretrained(ALLOWED.get(size, "org/small-model"), trust_remote_code=True, revision="3f1c2d0a9b8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a")
    return {"loaded": model.config.model_type}


def bootstrap() -> None:
    subprocess.run([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"], check=True)


@app.post("/models/no-remote")
def no_remote(name: str):
    return {"loaded": AutoModel.from_pretrained(name, trust_remote_code=None).config.model_type}


@app.post("/files/place")
def place(src: str):
    subprocess.run(["install", "-m", "644", src, "/srv/incoming/"], check=True)
    return "ok"
