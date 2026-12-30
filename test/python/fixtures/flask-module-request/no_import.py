import os


def no_import_flask_name():
    data = flask.request.data
    os.system(data)


def param_named_flask(flask):
    data = flask.request.data
    os.system(data)
