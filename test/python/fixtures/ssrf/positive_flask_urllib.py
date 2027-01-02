import urllib.request
from urllib.request import urlopen, Request
from flask import Flask, request

app = Flask(__name__)


@app.route('/urllib')
def handle_urllib():
    addr = request.args.get('addr')
    urllib.request.urlopen(addr)
    urllib.request.urlretrieve(addr, '/tmp/out')
    req = urllib.request.Request(addr)
    urlopen(req)
    req2 = Request(url=addr)
    urllib.request.urlopen(req2)
    return 'ok'
