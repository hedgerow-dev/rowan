"""A model loader that downloads by a configurable repo id, the chain v1's
TNT-SUPPLY-001 modeled."""

import argparse

import torch
from huggingface_hub import hf_hub_download


def load(repo_id: str):
    weights = hf_hub_download(repo_id=repo_id, filename="pytorch_model.bin")
    return torch.load(weights, map_location="cpu")  # expect: file


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo")
    args = parser.parse_args()
    ckpt = hf_hub_download(args.repo, "checkpoint.pt", revision="main")
    torch.load(ckpt)  # expect: file
