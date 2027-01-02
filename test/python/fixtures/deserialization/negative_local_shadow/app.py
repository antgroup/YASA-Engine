import pickle
import pickle as p
from pickle import loads, loads as p_loads, Unpickler
from flask import Flask, request

app = Flask(__name__)


@app.route("/local")
def handle_local():
    data = request.data
    pickle.loads(data)
    p.loads(data)
    loads(data)
    p_loads(data)
    pickle.Unpickler(data).load()
    Unpickler(data).load()
    return "ok"


@app.route("/redeclare")
def handle_redeclare():
    def local_loads(x):
        return x

    loads = local_loads
    loads(request.data)
    return "ok"
