import io
import re
import xml.etree.ElementTree as ET
from lxml import etree
from parsel import Selector
from fastapi import FastAPI

ALLOWED_USERS = {'alice', 'bob'}
XML_TEXT = '<users><user name="alice"/></users>'
XML_BYTES = b'<users><user name="alice"/></users>'

app = FastAPI()


class CustomRepo:
    def find(self, key: str):
        return key

    def findall(self, pattern: str):
        return [pattern]

    def xpath(self, expr: str):
        return expr


@app.get('/parameterized-and-static')
def handle_parameterized_and_static(user: str):
    tree = etree.parse(io.BytesIO(XML_BYTES))
    tree.xpath('//user[@name=$u]', u=user)
    tree.xpath('//user[@path=$path]', path=user)
    tree.xpath('//user[@name=$query]', query=user)
    tree.xpath('//user[@name=$u]', **{'u': user})
    tree.xpath("//user[@id='1']")
    etree.XPath('//user[@name=$u]')
    et_root = ET.fromstring(XML_TEXT)
    et_root.findall('./user')
    Selector(text='<r/>').xpath('//user')
    return {'ok': True}


@app.get('/non-xml')
def handle_non_xml(user: str, text: str):
    text.find(user)
    re.findall(user, text)
    repo = CustomRepo()
    repo.find(user)
    repo.findall(user)
    repo.xpath(user)
    et_root = ET.fromstring(XML_TEXT)
    # Non-XML scalar/string returns from findtext() and lxml.xpath() must not be treated as XML receivers.
    et_root.findtext('./user', '').find(user)
    tree = etree.parse(io.BytesIO(XML_BYTES))
    tree.xpath('string(//user)').find(user)
    return {'ok': True}


@app.get('/validated')
def handle_validated(user: str, uid: str):
    tree = etree.parse(io.BytesIO(XML_BYTES))
    if user in ALLOWED_USERS:
        tree.xpath(f"//user[@name='{user}']")
    if user == 'alice':
        tree.xpath("//user[@name='" + user + "']")
    if re.fullmatch(r'^[a-zA-Z0-9_-]+$', user):
        tree.xpath(f"//user[@name='{user}']")
    safe_uid = int(uid)
    tree.xpath(f"//user[@id='{safe_uid}']")
    tree.xpath(f"//user[@id='{int(uid)}']")
    cleaned = re.sub(r'[^a-zA-Z0-9_-]', '', user)
    tree.xpath(f"//user[@name='{cleaned}']")
    if not re.fullmatch(r'^[a-zA-Z0-9_]+$', user):
        return {'error': 'invalid'}
    tree.xpath(f"//user[@name='{user}']")
    return {'ok': True}
