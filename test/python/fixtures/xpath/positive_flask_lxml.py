import io
from lxml import etree
from flask import Flask, request

app = Flask(__name__)

XML_BYTES = b'<users><user name="alice"/></users>'


@app.route('/lxml')
def handle_lxml():
    user = request.args.get('user')
    tree = etree.parse(io.BytesIO(XML_BYTES))
    root = etree.fromstring(XML_BYTES)
    tree.xpath(f"//user[@name='{user}']")
    root.xpath("//user[@name='" + user + "']")
    tree.xpath("//user[@name='%s']" % user)
    tree.xpath("//user[@name='{}']".format(user))
    tree.xpath(_path=user)
    etree.XPath(user)
    etree.ETXPath(user)
    return 'ok'
