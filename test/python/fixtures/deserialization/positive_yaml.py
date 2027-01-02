import yaml
from yaml import unsafe_load
from flask import Flask, request

app = Flask(__name__)


@app.route("/yaml")
def handle_yaml():
    data = request.data
    yaml.unsafe_load(data)
    yaml.unsafe_load_all(data)
    unsafe_load(data)
    yaml.load(data, Loader=yaml.Loader)
    yaml.load(data, Loader=yaml.UnsafeLoader)
    yaml.load(data, Loader=yaml.CLoader)
    yaml.load(data, Loader=yaml.CUnsafeLoader)
    yaml.load(data, yaml.UnsafeLoader)
    yaml.load(data, Loader=yaml.FullLoader)
    yaml.load(data, Loader=yaml.CFullLoader)
    yaml.load(data)
    yaml.load_all(data)
    return "ok"


@app.route("/yaml-edge")
def handle_yaml_edge():
    data = request.data
    extra = request.args

    class ShadowSafeLoader:
        pass

    yaml.load(data, Loader=ShadowSafeLoader)
    yaml.load(**{"stream": data, "Loader": yaml.UnsafeLoader})
    yaml.load(data, **extra)
    return "ok"
