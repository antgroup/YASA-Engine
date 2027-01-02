import os
from robyn import Robyn, Request, Response

app = Robyn(__file__)


@app.before_request()
def before_parens(request: Request):
    os.system(request.headers.get("x-before"))
    return request


@app.before_request("/admin")
async def before_path(request):
    eval(request.query_params.get("q"))
    return request


@app.before_request
def before_bare_invalid(request):
    os.system(request.body)
    return request


@app.after_request()
def after_with_req(request: Request, response: Response):
    os.system(request.query_params.get("after"))
    return response


@app.after_request()
def after_only_response(response):
    os.system(response.headers.get("x-safe"))
    return response


@app.before_request()
def before_internal_deps(global_dependencies, router_dependencies):
    os.system(global_dependencies)
    os.system(router_dependencies)
