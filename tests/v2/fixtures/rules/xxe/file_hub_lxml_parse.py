"""A dataset loader that parses an annotation file from a configurable Hub repo
with a parser that fetches over the network."""

from huggingface_hub import hf_hub_download
from lxml import etree


def load_annotations(repo_id: str):
    path = hf_hub_download(repo_id=repo_id, filename="annotations.xml")
    parser = etree.XMLParser(no_network=False, dtd_validation=True)
    return etree.parse(path, parser)  # expect: file
