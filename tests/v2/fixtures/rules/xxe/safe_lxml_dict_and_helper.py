from flask import Flask, request
from lxml import etree

app = Flask(__name__)


def make_safe_parser():
    return etree.XMLParser(resolve_entities=False, no_network=True)


@app.post("/dict")
def parse_dict():
    opts = {"resolve_entities": False, "no_network": True}
    parser = etree.XMLParser(**opts)
    xml = request.data
    etree.fromstring(xml, parser=parser)
    return "ok"


@app.post("/helper")
def parse_helper():
    parser = make_safe_parser()
    xml = request.data
    etree.fromstring(xml, parser=parser)
    return "ok"


@app.post("/single-safe-dict")
def parse_single_safe():
    opts = {"resolve_entities": False}
    parser = etree.XMLParser(**opts)
    xml = request.data
    etree.fromstring(xml, parser=parser)
    return "ok"
