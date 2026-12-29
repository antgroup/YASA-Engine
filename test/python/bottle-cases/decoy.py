import os
from flask import Flask, request

app = Flask(__name__)


@app.get('/decoy')
def decoy():
    return os.system(request.args.get('cmd'))
