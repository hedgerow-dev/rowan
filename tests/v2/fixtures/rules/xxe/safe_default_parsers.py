"""Default parsers on untrusted XML. lxml 5+ does not expand external entities
by default, expat-based parsers ignore them since Python 3.7.1, and
ElementTree never expands them. Explicitly safe options are safe too."""

import xml.etree.ElementTree as ET
import xml.sax
from xml.dom import minidom, pulldom

from flask import Flask, request
from lxml import etree

app = Flask(__name__)
SAFE = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False)


@app.post("/a")
def a():
    return etree.fromstring(request.data).tag


@app.post("/b")
def b():
    return etree.fromstring(request.data, SAFE).tag


@app.post("/c")
def c():
    return ET.fromstring(request.data).tag


@app.post("/d")
def d():
    return minidom.parseString(request.data).documentElement.tagName


@app.post("/e")
def e():
    return str(sum(1 for _ in pulldom.parseString(request.get_data(as_text=True))))


@app.post("/f")
def f():
    handler = xml.sax.ContentHandler()
    xml.sax.parseString(request.data, handler)
    return "ok"


@app.post("/g")
def g():
    parser = xml.sax.make_parser()
    parser.setFeature(xml.sax.handler.feature_external_ges, False)
    parser.parse(request.files["doc"])
    return "ok"


@app.post("/h")
def h():
    unsafe = etree.XMLParser(resolve_entities=True)
    etree.fromstring(b"<config><debug>1</debug></config>", unsafe)
    return etree.fromstring(request.data).tag
