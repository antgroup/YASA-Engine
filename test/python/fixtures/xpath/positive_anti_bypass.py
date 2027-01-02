import io
import re
from lxml import etree
from fastapi import FastAPI

ALLOWED_USERS = ['alice', 'bob']
XML_BYTES = b'<users><user name="alice"/></users>'
app = FastAPI()


@app.get('/weak-regex')
def handle_weak_regex(user: str):
    tree = etree.parse(io.BytesIO(XML_BYTES))
    # Genuine bypasses / insufficient validation:
    if re.fullmatch(r'.*', user):
        tree.xpath(f"//user[@name='{user}']")
    if re.fullmatch(r"[^']+", user):
        tree.xpath(f"//user[@name='{user}']")
    if re.fullmatch(r'^[A-z]+$', user):
        tree.xpath(f"//user[@name='{user}']")
    if re.match(r'^[a-zA-Z0-9_]+$', user):
        tree.xpath(f"//user[@name='{user}']")
    partial_clean = re.sub(r"'", '', user)
    tree.xpath(f"//user[@name='{partial_clean}']")
    count_limited = re.sub(r'[^a-zA-Z0-9_-]', '', user, count=1)
    tree.xpath(f"//user[@name='{count_limited}']")
    # Conservative rejection policy: extra regex flags cannot be proven safe statically.
    if re.fullmatch(r'^[a-zA-Z0-9_]+$', user, re.DOTALL):
        tree.xpath(f"//user[@name='{user}']")
    return {'ok': True}


@app.get('/guard-bypass')
def handle_guard_bypass(user: str, other: str, extra: str):
    tree = etree.parse(io.BytesIO(XML_BYTES))
    # Positional arg 0 takes strict precedence over lxml variable kwarg `path=`.
    tree.xpath(f"//user[@name='{user}']", path='safe')
    if re.fullmatch(r'^[a-zA-Z0-9_]+$', other):
        tree.xpath(f"//user[@name='{user}']")
    ALLOWED_USERS.append(extra)
    if user in ALLOWED_USERS:
        tree.xpath(f"//user[@name='{user}']")
    if re.fullmatch(r'^[a-zA-Z0-9_]+$', user):
        user = other
        tree.xpath(f"//user[@name='{user}']")
    return {'ok': True}


@app.get('/shadow-int')
def handle_shadow_int(user: str):
    def int(value):
        return value

    tree = etree.parse(io.BytesIO(XML_BYTES))
    num = int(user)
    tree.xpath(f"//user[@id='{num}']")
    return {'ok': True}
