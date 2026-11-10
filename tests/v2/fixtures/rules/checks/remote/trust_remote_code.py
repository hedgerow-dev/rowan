"""Models loaded with their own code and no pinned revision (py-trust-remote-code)."""

from transformers import AutoModelForCausalLM, AutoTokenizer

MODEL = "example-org/chat-7b"

tokenizer = AutoTokenizer.from_pretrained(MODEL, trust_remote_code=True)  # expect: check
model = AutoModelForCausalLM.from_pretrained(  # expect: check
    MODEL,
    trust_remote_code=True,
    device_map="auto",
)


def embeddings(embedder_cls):
    return embedder_cls(model_name=MODEL, model_kwargs={"trust_remote_code": True})  # expect: check
