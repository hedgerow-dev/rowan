from flask import Flask, request
from lxml import etree

app = Flask(__name__)


def make_unsafe_parser():
    return etree.XMLParser(resolve_entities=True)


@app.post("/dict")
def parse_dict():
    opts = {"resolve_entities": True, "no_network": False}
    parser = etree.XMLParser(**opts)
    xml = request.data
    etree.fromstring(xml, parser=parser)  # expect: http_input
    return "ok"


@app.post("/helper")
def parse_helper():
    parser = make_unsafe_parser()
    xml = request.data
    etree.fromstring(xml, parser=parser)  # expect: http_input
    return "ok"
