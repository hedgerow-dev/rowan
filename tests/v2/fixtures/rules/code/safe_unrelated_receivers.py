"""Lookalike sinks: a torch model's .eval() mode switch and a .run() on an
object that is not a Python REPL."""

import torch
from langchain_core.tools import tool


class Runner:
    def run(self, task: str) -> str:
        return task.upper()


runner = Runner()


@tool
def classify(text: str) -> str:
    """Classify text with the local model."""
    model = torch.nn.Linear(4, 2)
    model.eval()
    return runner.run(text)
