import io
import xml.sax
import xml.sax.handler
from xml.sax.handler import feature_external_ges, feature_external_pes
from xml.dom import pulldom, minidom
import xml.etree.ElementTree as ET
from lxml import etree
import defusedxml.ElementTree as DET
import defusedxml.lxml as dlxml
import defusedxml.minidom as dminidom
import defusedxml.pulldom as dpulldom
import defusedxml.sax as dsax
from flask import Flask, request

app = Flask(__name__)

SAFE_MODULE_PARSER = etree.XMLParser(resolve_entities=False, no_network=True)


@app.route("/safe-xml")
def handle_safe_xml():
    data = request.data
    xml_text = request.args.get("xml")
    handler = xml.sax.ContentHandler()

    DET.fromstring(data)
    DET.parse(io.BytesIO(data))
    dlxml.fromstring(data)
    dlxml.parse(io.BytesIO(data))
    dminidom.parseString(xml_text)
    for _ev, _node in dpulldom.parseString(xml_text):
        pass
    dsax.parseString(xml_text, handler)

    p_false = etree.XMLParser(resolve_entities=False)
    p_internal = etree.XMLParser(resolve_entities="internal")
    p_hardened = etree.XMLParser(resolve_entities=False, no_network=True)
    p_net_no_dtd = etree.XMLParser(resolve_entities=False, no_network=False)
    p_internal_net_no_dtd = etree.XMLParser(resolve_entities="internal", no_network=False)
    _schema_doc = etree.XML(
        b'<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"><xs:element name="root" type="xs:string"/></xs:schema>'
    )
    _schema = etree.XMLSchema(_schema_doc)
    p_attr_with_schema = etree.XMLParser(resolve_entities=False, attribute_defaults=True, schema=_schema)

    etree.fromstring(data, parser=p_false)
    etree.fromstring(data, p_false)
    etree.fromstring(data, parser=etree.XMLParser(resolve_entities=False))
    etree.fromstring(data, parser=SAFE_MODULE_PARSER)
    etree.XML(data, parser=p_internal)
    etree.parse(io.BytesIO(data), parser=p_hardened)
    etree.fromstring(data, parser=p_net_no_dtd)
    etree.fromstring(data, parser=p_internal_net_no_dtd)
    etree.fromstring(data, parser=p_attr_with_schema)
    for _event, _elem in etree.iterparse(io.BytesIO(data), resolve_entities=False, no_network=True):
        pass

    sax_safe = xml.sax.make_parser()
    sax_safe.setFeature(xml.sax.handler.feature_external_ges, False)
    sax_safe.parse(io.BytesIO(data))
    for _ev, _node in pulldom.parseString(xml_text, parser=sax_safe):
        pass
    minidom.parseString(xml_text, parser=sax_safe)

    sax_safe_uri = xml.sax.make_parser()
    sax_safe_uri.setFeature("http://xml.org/sax/features/external-general-entities", False)
    sax_safe_uri.parse(io.BytesIO(data))

    ET.fromstring(data)
    ET.parse(io.BytesIO(data))
    ET.fromstring(data, parser=ET.XMLParser())
    unsafe_lxml = etree.XMLParser(resolve_entities=True)
    for _event, _elem in ET.iterparse(io.BytesIO(data), parser=unsafe_lxml):
        pass
    minidom.parseString(xml_text)
    minidom.parse(io.BytesIO(data))
    return "ok"


@app.route("/expat-pes-unsupported")
def handle_expat_pes_unsupported():
    data = request.data
    parser = xml.sax.make_parser()
    parser.setFeature(feature_external_ges, False)
    parser.setFeature(feature_external_pes, True)
    parser.parse(io.BytesIO(data))
    return "ok"
