"""A model-facing tool that parses XML it is handed with entity expansion on."""

from langchain_core.tools import tool
from lxml import etree

parser = etree.XMLParser(resolve_entities=True)


@tool
def summarize_sitemap(xml_text: str) -> str:
    """Count the URLs in a sitemap document."""
    root = etree.fromstring(xml_text.encode(), parser)  # expect: tool_param
    return str(len(root))
