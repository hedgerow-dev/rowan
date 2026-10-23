"""SAX and pulldom with external general entities switched on."""

import xml.sax
from xml.dom import pulldom
from xml.sax.handler import feature_external_ges

from fastapi import FastAPI

app = FastAPI()


class Collector(xml.sax.ContentHandler):
    def __init__(self):
        super().__init__()
        self.text = []

    def characters(self, content):
        self.text.append(content)


@app.get("/sax")
def sax_parse(doc: str):
    parser = xml.sax.make_parser()
    parser.setFeature(feature_external_ges, True)
    handler = Collector()
    parser.setContentHandler(handler)
    parser.feed(doc)  # expect: http_input
    return {"text": "".join(handler.text)}


@app.get("/pulldom")
def pulldom_parse(doc: str):
    parser = xml.sax.make_parser()
    parser.setFeature("http://xml.org/sax/features/external-general-entities", True)
    events = pulldom.parseString(doc, parser=parser)  # expect: http_input
    return {"n": sum(1 for _ in events)}
