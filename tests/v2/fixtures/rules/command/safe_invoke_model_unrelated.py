"""`converse` and `invoke_model` on objects that are not Bedrock runtime."""

import os

from chatbot import Agent
from model_registry import Registry

registry = Registry()
bot = Agent()


def score(name: str) -> None:
    # A model registry's invoke_model runs the operator's own scoring job.
    result = registry.invoke_model(modelId=name)
    os.system("echo " + result["body"].read().decode())


def greet(name: str) -> None:
    reply = bot.converse(name)
    os.system("echo " + reply["output"])

