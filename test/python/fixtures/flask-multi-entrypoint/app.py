import os

from flask import Flask, request

app = Flask(__name__)


@app.route("/data-one", methods=["POST"])
def route_data_one():
    data = request.data
    os.system(data)
    return "ok"


@app.route("/data-two", methods=["POST"])
def route_data_two():
    data = request.data
    os.system(data)
    return "ok"


@app.route("/data-three", methods=["POST"])
def route_data_three():
    data = request.data
    os.system(data)
    return "ok"


@app.route("/args")
def route_args():
    cmd = request.args.get("cmd")
    os.system(cmd)
    return "ok"


@app.route("/form", methods=["POST"])
def route_form():
    cmd = request.form.get("cmd")
    os.system(cmd)
    return "ok"


@app.route("/json", methods=["POST"])
def route_json():
    payload = request.json
    os.system(payload)
    return "ok"


@app.route("/safe-constant")
def route_safe_constant():
    os.system("echo ok")
    return "ok"


@app.route("/safe-local")
def route_safe_local():
    data = "safe"
    os.system(data)
    return "ok"
