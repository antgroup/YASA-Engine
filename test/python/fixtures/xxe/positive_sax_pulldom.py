import io
import xml.sax
import xml.sax.handler
from xml.dom import pulldom, minidom
import xml.etree.ElementTree as ET
from lxml import etree
import defusedxml.lxml as dlxml
from flask import Flask, request

app = Flask(__name__)


@app.route("/sax-defaults")
def handle_sax_defaults():
    data = request.data
    xml_text = request.args.get("xml")
    handler = xml.sax.ContentHandler()

    xml.sax.parse(io.BytesIO(data), handler)
    xml.sax.parseString(xml_text, handler)

    p_default = xml.sax.make_parser()
    p_default.parse(io.BytesIO(data))
    return "ok"


@app.route("/sax-explicit")
def handle_sax_explicit():
    data = request.data
    p_true = xml.sax.make_parser()
    p_true.setFeature(xml.sax.handler.feature_external_ges, True)
    p_true.parse(io.BytesIO(data))

    p_uri = xml.sax.make_parser()
    p_uri.setFeature("http://xml.org/sax/features/external-general-entities", True)
    p_uri.parse(io.BytesIO(data))
    return "ok"


@app.route("/pulldom")
def handle_pulldom():
    data = request.data
    xml_text = request.args.get("xml")
    p_true = xml.sax.make_parser()
    p_true.setFeature(xml.sax.handler.feature_external_ges, True)

    for _ev, _node in pulldom.parse(io.BytesIO(data)):
        pass
    for _ev, _node in pulldom.parseString(xml_text):
        pass
    for _ev, _node in pulldom.parseString(xml_text, parser=p_true):
        pass
    return "ok"


@app.route("/cross-lib")
def handle_cross_lib():
    data = request.data
    xml_text = request.args.get("xml")
    unsafe_lxml = etree.XMLParser(resolve_entities=True)
    p_true = xml.sax.make_parser()
    p_true.setFeature(xml.sax.handler.feature_external_ges, True)

    ET.fromstring(data, parser=unsafe_lxml)
    minidom.parseString(xml_text, parser=p_true)
    return "ok"


@app.route("/defusedxml-custom-parser")
def handle_defusedxml_custom_parser():
    data = request.data
    unsafe_lxml = etree.XMLParser(resolve_entities=True)
    dlxml.fromstring(data, parser=unsafe_lxml)
    return "ok"
