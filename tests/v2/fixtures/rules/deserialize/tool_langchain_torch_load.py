import torch
from langchain_core.tools import tool


@tool
def load_checkpoint(path: str) -> str:
    """Load a training checkpoint and report its step."""
    state = torch.load(path, map_location="cpu")  # expect: tool_param
    return str(state["step"])


@tool("load_legacy")
def load_legacy(path: str) -> str:
    """Load a checkpoint saved by an old trainer."""
    state = torch.load(path, weights_only=False)  # expect: tool_param
    return str(state["epoch"])
