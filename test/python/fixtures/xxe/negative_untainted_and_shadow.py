import json
import xml.sax
from xml.dom import pulldom
from lxml import etree
from flask import Flask, request

app = Flask(__name__)

STATIC_XML = "<root><item>hello</item></root>"


class LocalParser:
    def parse(self, raw):
        return raw


def fromstring(raw):
    return raw


@app.route("/untainted")
def handle_untainted():
    data = request.data
    etree.fromstring(STATIC_XML, parser=etree.XMLParser(resolve_entities=True))
    xml.sax.parseString("<root/>", xml.sax.ContentHandler())
    pulldom.parseString("<root/>")
    LocalParser().parse(data)
    fromstring(data)
    json.loads(data)
    return "ok"
