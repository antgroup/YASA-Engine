import os
import flask
import flask as fl
import fake_flask as ff
from flask import Flask, request
from mypkg import flask as pkg_flask

app = flask.Flask(__name__)
alias_app = fl.Flask(__name__)
from_app = Flask(__name__)


class SafeRequest:
    data = "safe"


class FakeFlask:
    request = SafeRequest()


class Custom:
    def __init__(self):
        self.request = SafeRequest()


@app.route("/mod/data")
def route_mod_data():
    data = flask.request.data
    os.system(data)


@app.route("/mod/args")
def route_mod_args():
    cmd = flask.request.args.get("cmd")
    os.system(cmd)


@app.route("/mod/form")
def route_mod_form():
    cmd = flask.request.form.get("cmd")
    os.system(cmd)


@app.route("/mod/json")
def route_mod_json():
    payload = flask.request.json
    os.system(payload)


@app.route("/mod/headers")
def route_mod_headers():
    hdr = flask.request.headers.get("X-Cmd")
    os.system(hdr)


@app.route("/mod/cookies")
def route_mod_cookies():
    ck = flask.request.cookies.get("c")
    os.system(ck)


@app.route("/mod/values")
def route_mod_values():
    val = flask.request.values.get("v")
    os.system(val)


@alias_app.route("/alias/args")
def route_alias_args():
    cmd = fl.request.args.get("cmd")
    os.system(cmd)


@from_app.route("/from/data")
def route_from_data():
    data = request.data
    os.system(data)


@app.route("/neg/shadow")
def route_shadow_local():
    flask = FakeFlask()
    data = flask.request.data
    os.system(data)


@app.route("/neg/custom")
def route_custom_obj():
    obj = Custom()
    data = obj.request.data
    os.system(data)


@app.route("/neg/fake")
def route_fake_module():
    data = ff.request.data
    os.system(data)


@app.route("/neg/pkg")
def route_pkg_module():
    data = pkg_flask.request.data
    os.system(data)


@app.route("/neg/const")
def route_safe_constant():
    cmd = "echo ok"
    os.system(cmd)
