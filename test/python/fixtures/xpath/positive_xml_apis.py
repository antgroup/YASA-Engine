import io
import xml.etree.ElementTree as ET
import defusedxml.ElementTree as DET
from lxml import etree
from parsel import Selector
from fastapi import FastAPI

app = FastAPI()

XML_TEXT = '<users><user name="alice"/></users>'
XML_BYTES = b'<users><user name="alice"/></users>'


@app.get('/et')
def handle_elementtree(user: str):
    et_root = ET.fromstring(XML_TEXT)
    et_root.findall(user)
    et_tree = ET.parse(io.StringIO(XML_TEXT))
    et_tree.find(path=user)
    det_root = DET.fromstring(XML_TEXT)
    det_root.find(user)
    det_root.findtext(user)
    list(det_root.iterfind(user))
    return {'ok': True}


@app.get('/selector-and-chain')
def handle_selector_and_chain(user: str, xml_doc: str):
    sel = Selector(text=xml_doc)
    sel.xpath(user)
    Selector(text=xml_doc).xpath(query=user)
    root = etree.parse(io.BytesIO(XML_BYTES)).getroot()
    root.findall(f".//user[@name='{user}']")
    expr = f"//user[@name='{user}']"
    root.xpath(expr)
    child = root.find('./user')
    child.find(user)
    return {'ok': True}
