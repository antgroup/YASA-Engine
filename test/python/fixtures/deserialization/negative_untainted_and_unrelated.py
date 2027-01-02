import json
import pickle
from pickle import Unpickler
import yaml
from flask import Flask, request

app = Flask(__name__)


class CustomParser:
    def load(self, x):
        return x

    def loads(self, x):
        return x


@app.route("/untainted")
def handle_untainted():
    local_data = b"constant"
    pickle.loads(b"\x80\x04}")
    pickle.loads(local_data)
    Unpickler(b"const").load()
    yaml.load("a: 1")
    torch_missing = None
    return str(torch_missing)


@app.route("/unrelated")
def handle_unrelated():
    data = request.data
    parser = CustomParser()
    json.loads(data)
    parser.load(data)
    parser.loads(data)
    p = pickle
    p = parser
    p.loads(data)
    return "ok"


def shadow_pickle(pickle):
    pickle.loads(request.data)


def shadow_yaml(yaml):
    yaml.load(request.data)


def shadow_unpickler(Unpickler):
    Unpickler(request.data).load()
