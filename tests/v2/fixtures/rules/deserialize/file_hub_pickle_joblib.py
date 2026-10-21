"""Pickle-based model files fetched by a non-constant repo id. joblib.load
and torch.load take the downloaded path directly; an open() of that path
would also match the path-traversal class, which shares this source."""

import os

import joblib
from huggingface_hub import hf_hub_download, snapshot_download


def load_tokenizer(org: str, name: str):
    path = hf_hub_download(repo_id=f"{org}/{name}", filename="tokenizer.joblib")
    return joblib.load(path)  # expect: file


def load_sklearn(repo: str):
    local_dir = snapshot_download(repo_id=repo)
    return joblib.load(os.path.join(local_dir, "model.joblib"))  # expect: file
