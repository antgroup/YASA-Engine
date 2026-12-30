import requests
from requests import Session, get as req_get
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
