"""Remote code pinned to a reviewed commit, or not trusted at all."""

from transformers import AutoModel, AutoModelForCausalLM

MODEL = "example-org/chat-7b"
REVISION = "3f1c2d0a9b8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a"

model = AutoModelForCausalLM.from_pretrained(MODEL, trust_remote_code=True, revision=REVISION)
plain = AutoModel.from_pretrained(MODEL)
off = AutoModel.from_pretrained(MODEL, trust_remote_code=False)


def embeddings(embedder_cls):
    return embedder_cls(model_name=MODEL, model_kwargs={"trust_remote_code": True, "revision": REVISION})
