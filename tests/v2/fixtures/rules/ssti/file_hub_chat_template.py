"""A chat template fetched from a configurable Hub repo and compiled with plain
Jinja, the shape of the llama-cpp-python GGUF bug (CVE-2024-34359), where a
model file's template ran code. transformers itself uses a sandbox for this."""

from pathlib import Path

from huggingface_hub import hf_hub_download
from jinja2 import Environment


def load_chat_template(repo_id: str):
    path = hf_hub_download(repo_id=repo_id, filename="chat_template.jinja")
    source = Path(path).read_text(encoding="utf-8")
    return Environment().from_string(source)  # expect: file
