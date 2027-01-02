import io
import pickle
import pickle as pkl
from pickle import loads as ploads, Unpickler
import _pickle
import dill
import marshal
import shelve
import jsonpickle
from flask import Flask, request

app = Flask(__name__)


@app.route("/pickle")
def handle_pickle():
    data = request.data
    pickle.loads(data)
    pickle.load(io.BytesIO(data))
    pkl.loads(data)
    ploads(data)
    Unpickler(io.BytesIO(data)).load()
    u = pickle.Unpickler(io.BytesIO(data))
    u.load()
    pickle.loads(data=data)
    args = (data,)
    pickle.loads(*args)
    return "ok"


@app.route("/others")
def handle_others():
    data = request.data
    db_path = request.args.get("db_path")
    _pickle.loads(data)
    dill.load(io.BytesIO(data))
    marshal.loads(data)
    shelve.open(db_path)
    jsonpickle.decode(data)
    return "ok"
