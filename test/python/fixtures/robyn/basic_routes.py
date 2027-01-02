import os
import robyn as rb
from robyn import Request as Req, Robyn as App

app = App(__file__)
mod_app = rb.Robyn(__file__)


@app.get("/query")
async def get_query(request: Req):
    cmd = request.query_params.get("cmd")
    os.system(cmd)


@app.post("/body")
async def post_body(request: Req):
    eval(request.body)


@app.put("/json")
def put_json(request):
    data = request.json()
    eval(data["cmd"])


@app.delete("/headers")
async def delete_headers(req: Req):
    cmd = req.headers["x-cmd"]
    os.system(cmd)


@app.patch("/form")
async def patch_form(request):
    val = request.form_data.get("expr")
    eval(val)


@app.post("/files")
def post_files(request):
    f = request.files.get("name")
    open(f)


@app.options("/meta")
async def options_meta(request):
    os.system(request.ip_addr)


@app.connect("/conn")
def connect_url(request):
    os.system(request.url.path)


@app.trace("/ident")
async def trace_identity(request):
    if request.identity:
        os.system(request.identity.claims["cmd"])


@mod_app.get("/pos/:cmd")
def positional_req(r: rb.Request):
    os.system(r.path_params.get("cmd"))
