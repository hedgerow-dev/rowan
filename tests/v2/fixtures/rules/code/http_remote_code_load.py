"""A model, dataset or hub repo chosen by the request, loaded with its own code."""

import torch
from datasets import load_dataset
from fastapi import FastAPI
from transformers import AutoModel, pipeline

app = FastAPI()
# Pinned, so only the name chosen by the request is at fault here.
PINNED = "3f1c2d0a9b8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a"


@app.post("/models/load")
def load_model(name: str):
    model = AutoModel.from_pretrained(name, trust_remote_code=True, revision=PINNED)  # expect: http_input
    return {"loaded": model.config.model_type}


@app.post("/classify")
def classify(model_id: str, text: str):
    clf = pipeline("text-classification", model=model_id, trust_remote_code=True, revision=PINNED)  # expect: http_input
    return clf(text)


@app.post("/datasets")
def preview(dataset: str):
    ds = load_dataset(dataset, split="train[:5]", trust_remote_code=True, revision=PINNED)  # expect: http_input
    return ds.to_dict()


@app.post("/hub")
def hub(repo: str, entry: str):
    model = torch.hub.load(repo, entry)  # expect: http_input
    return {"params": sum(p.numel() for p in model.parameters())}


@app.post("/models/load-by-keyword")
def load_by_keyword(name: str):
    model = AutoModel.from_pretrained(pretrained_model_name_or_path=name, trust_remote_code=True, revision=PINNED)  # expect: http_input
    return {"loaded": model.config.model_type}
