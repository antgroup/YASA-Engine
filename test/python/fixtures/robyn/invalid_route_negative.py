import os
from robyn import Robyn, Request

app = Robyn(__file__)


class UnrelatedEnum:
    GET = "GET"


def bad_verb(request: Request):
    os.system(request.query_params.get("cmd"))


def lower_verb(request: Request):
    os.system(request.query_params.get("cmd"))


def trace_str(request: Request):
    os.system(request.query_params.get("cmd"))


def connect_str(request: Request):
    os.system(request.query_params.get("cmd"))


def unrelated_enum_verb(request: Request):
    os.system(request.query_params.get("cmd"))


app.add_route("BOGUS", "/bad", bad_verb)
app.add_route("get", "/lower", lower_verb)
app.add_route("TRACE", "/trace-str", trace_str)
app.add_route("CONNECT", "/connect-str", connect_str)
app.add_route(UnrelatedEnum.GET, "/unrelated", unrelated_enum_verb)
