import requests
from flask import Flask, request

app = Flask(__name__)


@app.route('/shadow')
def handle_shadow():
    target = request.args.get('url')
    requests.get(target)
    requests.post(url=target)
    return 'ok'
