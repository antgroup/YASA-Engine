import os
import pickle
import requests
import sqlite3
from blacksheep import Application, Request

app = Application()
conn = sqlite3.connect(":memory:")
cursor = conn.cursor()


@app.router.get("/items/{item_id}")
async def get_item(request: Request, item_id: str):
    q = request.query["q"][0]
    os.system(q)
    eval(item_id)
    return {"item_id": item_id}


@app.router.post("/submit")
async def submit_json(request: Request):
    data = await request.json()
    cmd = str(data.get("cmd", ""))
    os.popen(cmd)
    return {"ok": True}


@app.router.put("/form")
async def submit_form(request):
    form = await request.form()
    cmd = str(form.get("cmd", ""))
    os.system(cmd)
    return {"ok": True}


@app.router.delete("/raw")
async def delete_raw(request: Request):
    body = await request.text()
    open(body, "r")
    return {"ok": True}


@app.router.patch("/bytes")
async def patch_bytes(request: Request):
    raw = await request.read()
    pickle.loads(raw)
    return {"ok": True}


@app.router.head("/hdr")
async def head_header(request: Request):
    hdr = request.get_first_header(b"x-cmd")
    if hdr is not None:
        os.system(hdr.decode("utf-8"))
    return {"ok": True}


@app.router.options("/cookie")
async def options_cookie(request: Request):
    ck = request.get_cookie("c")
    if ck is not None:
        eval(ck)
    return {"ok": True}


@app.router.route("/rv/{slug}", methods=["GET"])
async def route_values_view(request: Request, slug: str):
    target_url = request.route_values["slug"]
    requests.get(target_url)
    return {"slug": slug}


@app.router.get("/hdr-sql")
async def header_sql_view(request: Request):
    hdr = request.get_first_header(b"x-sql")
    if hdr is not None:
        cursor.execute(hdr.decode("utf-8"))
    return {"ok": True}
