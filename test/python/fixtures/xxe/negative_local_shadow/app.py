from flask import Flask, request
import lxml
from lxml import etree
import lxml.etree as le

app = Flask(__name__)


@app.route("/local-shadow")
def handle_local_shadow():
    data = request.data
    parser = lxml.etree.XMLParser(resolve_entities=True)
    lxml.etree.fromstring(data, parser=parser)
    etree.fromstring(data, parser=etree.XMLParser(resolve_entities=True))
    le.fromstring(data, parser=le.XMLParser(resolve_entities=True))
    return "ok"
