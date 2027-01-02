import os
import flask

app = flask.Flask(__name__)


@app.route("/local")
def route_local_flask():
    data = flask.request.data
    os.system(data)
