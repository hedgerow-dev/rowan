"""Trusted-publisher kernels with fixed versions/revisions, and fixed native libraries."""

import ctypes
import os
from pathlib import Path

import torch
from fastapi import FastAPI
from huggingface_hub import HfApi
from kernels import LayerRepository, get_kernel, get_local_kernel, load_kernel
from transformers import AutoModel

app = FastAPI()
HERE = os.path.dirname(__file__)
PINNED = "281eca0bef25176754f9e55cee447a7e99264e01"
FIXED_REPO = "kernels-community/activation"
FIXED_LOCK = Path(HERE) / "kernels.lock"


@app.post("/kernels/trusted-only")
def load_trusted_only(repo: str):
    mod = get_kernel(repo, version=1)
    off = get_kernel(repo, version=1, trust_remote_code=False)
    layer = LayerRepository(repo, layer_name="RMSNorm", version=1)
    return {"mod": mod.__name__, "off": off.__name__, "layer": str(layer)}


@app.post("/kernels/fixed")
def load_fixed(x: str):
    mod = get_kernel(FIXED_REPO, revision=PINNED)
    local = get_local_kernel(Path(HERE) / "bundled_kernel")
    locked = load_kernel(FIXED_REPO, lockfile=FIXED_LOCK)
    return {"x": x, "mod": mod.__name__, "local": local.__name__, "locked": locked.__name__}


@app.post("/models/attn-safe")
def load_attn_safe(attn: str):
    model = AutoModel.from_pretrained("Qwen/Qwen3-0.6B", attn_implementation=attn, allow_all_kernels=False)
    return {"loaded": model.config.model_type}


def load_system_and_bundled_libs() -> None:
    ctypes.CDLL(None)
    ctypes.CDLL("libc.so.6")
    torch.ops.load_library(os.path.join(HERE, "_bundled_ops.so"))
    api = HfApi()
    fixed_so = api.hf_hub_download(repo_id=FIXED_REPO, filename="build/_ops.so", revision=PINNED)
    ctypes.CDLL(fixed_so)
