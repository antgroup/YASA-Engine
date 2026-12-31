import flask


def read_module_query():
    name = flask.request.args.get("file")
    with open(name, "r") as stream:
        return stream.read()
