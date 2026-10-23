"""An invoice import endpoint whose lxml parser was set to expand entities,
so <!ENTITY x SYSTEM "file:///etc/passwd"> lands in the parsed invoice."""

import io

from flask import Flask, request
from lxml import etree

app = Flask(__name__)
PARSER = etree.XMLParser(resolve_entities=True, load_dtd=True)


@app.post("/invoices")
def import_invoice():
    root = etree.fromstring(request.data, PARSER)  # expect: http_input
    return {"total": root.findtext("total")}


@app.post("/feeds")
def import_feed():
    parser = etree.XMLParser(no_network=False)
    tree = etree.parse(io.BytesIO(request.get_data()), parser=parser)  # expect: http_input
    return {"items": len(tree.getroot())}


@app.post("/inline")
def inline():
    doc = etree.XML(request.data, etree.XMLParser(resolve_entities=True))  # expect: http_input
    return {"tag": doc.tag}


@app.post("/stream")
def stream():
    events = etree.iterparse(request.files["doc"], resolve_entities=True)  # expect: http_input
    return {"n": sum(1 for _ in events)}
