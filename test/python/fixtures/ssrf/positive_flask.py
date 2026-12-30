import requests
from requests import Session, get as req_get
import urllib.request
from urllib.request import urlopen, Request, urlretrieve
from flask import Flask, request

app = Flask(__name__)


@app.route('/requests')
def handle_requests():
    target = request.args.get('target')
    requests.get(target)
    requests.post(url=target)
    requests.request('GET', target)
    req_get(target, allow_redirects=False)
    s = requests.Session()
    s.get(target)
    with Session() as s2:
        s2.put(url=target)
    return 'ok'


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
