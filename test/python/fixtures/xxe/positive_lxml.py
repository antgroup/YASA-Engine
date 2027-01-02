import io
from flask import Flask, request
from lxml import etree

app = Flask(__name__)


def build_dynamic_parser(flag):
    return etree.XMLParser(resolve_entities=flag)


@app.route("/lxml-explicit")
def handle_lxml_explicit():
    data = request.data
    unsafe_parser = etree.XMLParser(resolve_entities=True)
    local_xxe_parser = etree.XMLParser(resolve_entities=True, no_network=True)
    dtd_net_parser = etree.XMLParser(resolve_entities=False, load_dtd=True, no_network=False)
    dtd_valid_parser = etree.XMLParser(resolve_entities=False, dtd_validation=True)
    attr_default_parser = etree.XMLParser(resolve_entities=False, attribute_defaults=True)

    etree.fromstring(data, parser=unsafe_parser)
    etree.fromstring(data, unsafe_parser)
    etree.fromstring(data, parser=local_xxe_parser)
    etree.parse(io.BytesIO(data), parser=etree.XMLParser(resolve_entities=True))
    for _event, _elem in etree.iterparse(io.BytesIO(data), resolve_entities=True):
        pass
    etree.fromstring(data, parser=dtd_net_parser)
    etree.fromstring(data, parser=dtd_valid_parser)
    etree.fromstring(data, parser=attr_default_parser)
    return "ok"


@app.route("/lxml-defaults")
def handle_lxml_defaults():
    data = request.data
    default_parser = etree.XMLParser()
    compat_parser = etree.ETCompatXMLParser()
    dyn_flag = request.args.get("resolve")
    dyn_parser = build_dynamic_parser(dyn_flag)

    etree.fromstring(data, parser=default_parser)
    etree.fromstring(data)
    etree.XML(data)
    for _event, _elem in etree.iterparse(io.BytesIO(data)):
        pass
    etree.parse(io.BytesIO(data), parser=compat_parser)
    etree.fromstring(data, parser=dyn_parser)
    return "ok"


@app.route("/lxml-path")
def handle_lxml_path():
    xml_path = request.args.get("path")
    unsafe_parser = etree.XMLParser(resolve_entities=True)
    etree.parse(xml_path, parser=unsafe_parser)
    return "ok"
