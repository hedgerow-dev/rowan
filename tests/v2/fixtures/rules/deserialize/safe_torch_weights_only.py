import numpy as np
import torch
from flask import Flask, request
from huggingface_hub import hf_hub_download
from langchain_core.tools import tool

app = Flask(__name__)


@app.post("/weights")
def upload_weights():
    state = torch.load(request.files["weights"], weights_only=True)
    arrays = np.load(request.files["arrays"])
    return {"tensors": len(state), "arrays": len(arrays)}


@tool
def load_checkpoint(repo_id: str) -> str:
    """Load published weights."""
    path = hf_hub_download(repo_id=repo_id, filename="model.pt")
    state = torch.load(path, map_location="cpu", weights_only=True)
    return str(len(state))
