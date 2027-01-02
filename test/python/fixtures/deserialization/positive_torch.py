import io
import torch
from flask import Flask, request

app = Flask(__name__)


@app.route("/torch")
def handle_torch():
    data = request.data
    flag = request.args.get("safe")
    extra = request.args
    torch.load(io.BytesIO(data), weights_only=False)
    torch.load(io.BytesIO(data), **{"weights_only": False})
    torch.load(io.BytesIO(data))
    torch.load(io.BytesIO(data), map_location="cpu")
    torch.load(io.BytesIO(data), weights_only=flag)
    torch.load(io.BytesIO(data), **extra)
    return "ok"
