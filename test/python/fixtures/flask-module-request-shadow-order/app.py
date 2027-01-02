import os
import flask
import flask as fl

app = flask.Flask(__name__)
alias_app = fl.Flask(__name__)


class SafeRequest:
    data = "safe"


class FakeFlask:
    request = SafeRequest()


@app.route("/shadow-first")
def shadow_first():
    flask = FakeFlask()
    data = flask.request.data
    os.system(data)


@app.route("/shadow-tuple")
def shadow_tuple():
    flask, _other = FakeFlask(), "safe"
    data = flask.request.data
    os.system(data)


@app.route("/shadow-branch")
def shadow_branch():
    flag = True
    if flag:
        flask = FakeFlask()
        data = flask.request.data
        os.system(data)


@app.route("/module-after-shadow")
def module_after_shadow():
    data = flask.request.data
    os.system(data)


@alias_app.route("/alias-after-shadow")
def alias_after_shadow():
    cmd = fl.request.args.get("cmd")
    os.system(cmd)
