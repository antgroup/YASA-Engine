import cPickle
from flask import Flask, request

app = Flask(__name__)


@app.route("/legacy")
def handle_legacy():
    data = request.data
    cPickle.loads(data)
    return "ok"
