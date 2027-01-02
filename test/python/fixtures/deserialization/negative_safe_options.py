import io
import yaml
import yaml as y
from yaml import SafeLoader as SL
import torch
from flask import Flask, request

app = Flask(__name__)


@app.route("/safe-yaml")
def handle_safe_yaml():
    data = request.data
    yaml.safe_load(data)
    yaml.safe_load_all(data)
    yaml.load(data, Loader=yaml.SafeLoader)
    yaml.load(data, Loader=yaml.BaseLoader)
    yaml.load(data, Loader=y.CSafeLoader)
    yaml.load(data, Loader=y.CBaseLoader)
    yaml.load(data, Loader=SL)
    yaml.load(data, yaml.SafeLoader)
    ldr = yaml.SafeLoader
    yaml.load(data, Loader=ldr)
    yaml.load_all(data, Loader=yaml.SafeLoader)
    yaml.load(data, Loader=None)
    yaml.load(data, **{"Loader": yaml.SafeLoader})
    yaml.load(data, **{"Loader": None})
    return "ok"


@app.route("/safe-torch")
def handle_safe_torch():
    data = request.data
    safe_flag = True
    torch.load(io.BytesIO(data), weights_only=True)
    torch.load(io.BytesIO(data), map_location="cpu", weights_only=True)
    torch.load(io.BytesIO(data), weights_only=safe_flag)
    torch.load(io.BytesIO(data), **{"weights_only": True})
    return "ok"
