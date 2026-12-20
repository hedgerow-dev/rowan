"""Hugging Face `kernels` loaders driven by request parameters."""

from pathlib import Path

from fastapi import FastAPI
from kernels import (
    LayerRepository,
    LocalLayerRepository,
    get_kernel,
    get_local_kernel,
    load_kernel,
)
from transformers import AutoModel

app = FastAPI()
PINNED = "281eca0bef25176754f9e55cee447a7e99264e01"


@app.post("/kernels/untrusted-repo")
def load_untrusted_repo(repo: str):
    mod = get_kernel(repo, revision=PINNED, trust_remote_code=True)  # expect: http_input
    return {"loaded": mod.__name__}


@app.post("/kernels/untrusted-revision")
def load_untrusted_revision(rev: str):
    # Even on a trusted publisher repo, an unmerged PR commit SHA resolves and runs.
    mod = get_kernel("kernels-community/activation", revision=rev)  # expect: http_input
    return {"loaded": mod.__name__}


@app.post("/kernels/local")
def load_local(kernel_dir: str):
    mod = get_local_kernel(Path(kernel_dir))  # expect: http_input
    return {"loaded": mod.__name__}


@app.post("/kernels/layer")
def build_layer_repo(repo: str):
    layer = LayerRepository(repo_id=repo, layer_name="RMSNorm", revision=PINNED, trust_remote_code=True)  # expect: http_input
    return {"layer": str(layer)}


@app.post("/kernels/local-layer")
def build_local_layer_repo(kernel_dir: str):
    layer = LocalLayerRepository(repo_path=Path(kernel_dir), layer_name="RMSNorm")  # expect: http_input
    return {"layer": str(layer)}


@app.post("/kernels/locked")
def load_from_lockfile(lock_path: str):
    mod = load_kernel("kernels-community/activation", lockfile=Path(lock_path))  # expect: http_input
    return {"loaded": mod.__name__}


@app.post("/models/attn-kernel")
def load_attn_kernel(attn: str):
    model = AutoModel.from_pretrained("Qwen/Qwen3-0.6B", attn_implementation=attn, allow_all_kernels=True)  # expect: http_input
    return {"loaded": model.config.model_type}
