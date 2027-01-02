import os
from robyn import Robyn, Request, HttpMethod

app = Robyn(__file__)


async def imperative_get(request: Request):
    os.system(request.query_params.get("cmd"))


def imperative_kw(request: Request, slug):
    eval(slug)


def imperative_enum(request: Request):
    os.system(request.body)


def imperative_enum_trace(request: Request):
    os.system(request.headers.get("x-trace"))


def imperative_alias_target(request: Request):
    os.system(request.headers.get("x-alias"))


alias_handler = imperative_alias_target

app.add_route("GET", "/imp", imperative_get)
app.add_route(route_type="POST", endpoint="/kw/:slug", handler=imperative_kw)
app.add_route(HttpMethod.POST, "/enum", imperative_enum)
app.add_route(HttpMethod.TRACE, "/trace", imperative_enum_trace)
app.add_route("GET", "/alias", alias_handler)
