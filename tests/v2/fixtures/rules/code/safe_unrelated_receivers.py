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


def run_report(lambda_client, wrapper, model_registry, chat_client, model_lambda, payload: str) -> None:
    """boto3's Lambda client and unrelated receivers also have an invoke."""
    import boto3

    exec(compile(lambda_client.invoke(Payload=payload)["Body"], "<report>", "exec"))
    exec(wrapper.invoke(payload))
    exec(model_registry.invoke(payload))
    exec(chat_client.invoke(payload))
    exec(model_lambda.invoke(payload))
    model = boto3.client("lambda")
    exec(model.invoke(Payload=payload))


class QueueHolder:
    def __init__(self, agent_queue):
        self.agent_queue = agent_queue

    def dispatch(self, payload: str) -> None:
        exec(self.agent_queue.invoke(payload))


class CrossPairSafeHolder:
    def __init__(self, lambda_client, agent_queue):
        import boto3
        from langchain_openai import ChatOpenAI

        self.summarizer = ChatOpenAI(model="gpt-4o-mini")
        self.lambda_client = lambda_client
        self.agent_queue = agent_queue
        self.model = boto3.client("lambda")

    def call_unrelated(self, payload: str) -> None:
        exec(self.lambda_client.invoke(Payload=payload)["Body"])
        exec(self.agent_queue.invoke(payload))
        exec(self.model.invoke(Payload=payload)["Body"])


def dict_union_and_kw_lambda(sess, defaults: dict, overrides: dict, payload: str) -> None:
    merged = defaults | overrides
    exec(merged.invoke(payload))
    model = sess.client(service_name="lambda")
    exec(model.invoke(Payload=payload))

