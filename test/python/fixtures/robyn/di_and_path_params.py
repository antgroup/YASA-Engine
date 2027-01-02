import os
from robyn import Robyn, Request, Headers
from robyn.robyn import QueryParams
from robyn.types import PathParams, FormData, Files, Body

app = Robyn(__file__)


class SearchQuery(QueryParams):
    cmd: str


class CustomPayload:
    body: str


@app.get("/di-query")
async def di_query(query_params: QueryParams):
    os.system(query_params.get("cmd"))


@app.get("/di-subclass")
async def di_subclass(request: Request, query_params: SearchQuery):
    os.system(query_params.get("cmd"))


@app.get("/di-headers")
def di_headers(headers: Headers):
    eval(headers.get("x-eval"))


@app.get("/di-path/:item")
def di_path(path_params: PathParams):
    os.system(path_params.get("item"))


@app.post("/di-form")
async def di_form(form_data: FormData, files: Files):
    os.system(form_data.get("name"))
    open(files.get("upload"))


@app.post("/di-body")
async def di_body(body: Body):
    eval(body)


@app.post("/reserved-names")
def reserved_names(query_params, headers, body):
    os.system(query_params.get("cmd"))
    eval(headers.get("x-expr"))
    eval(body)


@app.get("/reserved-annotated")
def reserved_annotated(req: str, url):
    os.system(req.query_params.get("cmd"))
    os.system(url)


@app.get("/http-res")
def http_res_param(res):
    os.system(res)


@app.get("/users/:user_id")
def path_colon(user_id):
    os.system(user_id)


@app.get("/posts/:post_id")
def path_second(post_id: str):
    os.system(post_id)


@app.get("/standalone")
def standalone_query(x, q: str, opt: str = "a"):
    os.system(x)
    eval(q)
    os.system(opt)


@app.post("/safe-custom-type")
def safe_custom_type(item: CustomPayload):
    os.system(item.body)


@app.get("/internal-deps")
def internal_deps(global_dependencies, router_dependencies):
    os.system(global_dependencies)
    os.system(router_dependencies)
