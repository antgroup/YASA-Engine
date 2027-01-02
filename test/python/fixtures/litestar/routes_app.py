import os
import pickle
import sqlite3
import subprocess
import requests
from litestar import Litestar, Request, delete, get, patch, post, put, route
from litestar.di import Provide


def get_internal_service() -> dict:
    return {"name": "internal"}


@get("/items/{item_id:str}")
def get_item(item_id: str) -> dict:
    os.system(item_id)
    return {"id": item_id}


@post("/submit")
def submit_item(data: dict) -> dict:
    eval(data["expr"])
    return {"ok": True}


@put("/update")
def update_item(request: Request) -> dict:
    cmd = request.query_params.get("cmd")
    os.popen(cmd)
    return {"ok": True}


@patch("/patch")
def patch_item(request: Request) -> dict:
    hdr = request.headers.get("x-cmd")
    subprocess.run(hdr)
    return {"ok": True}


@delete("/del/{target:str}")
def delete_item(target: str) -> dict:
    open(target)
    return {"deleted": target}


@route(path=["/multi/{rid:str}"], http_method=["GET", "POST"])
def multi_route(rid: str) -> dict:
    requests.get(rid)
    return {"rid": rid}


@post("/async-json")
async def async_json_handler(request: Request) -> dict:
    payload = await request.json()
    eval(payload["expr"])
    return {"ok": True}


@post("/async-body")
async def async_body_handler(request: Request) -> dict:
    raw = await request.body()
    pickle.loads(raw)
    return {"ok": True}


@post("/async-form")
async def async_form_handler(request: Request) -> dict:
    form = await request.form()
    conn = sqlite3.connect(":memory:")
    cursor = conn.cursor()
    name = form.get("name")
    cursor.execute(f"SELECT * FROM items WHERE name = '{name}'")
    return {"ok": True}


@get("/di-mix", dependencies={"svc": Provide(get_internal_service)})
def di_mix_handler(svc: dict, q: str) -> dict:
    os.system(svc["name"])
    os.popen(q)
    return {"ok": True}


app = Litestar(
    route_handlers=[
        get_item,
        submit_item,
        update_item,
        patch_item,
        delete_item,
        multi_route,
        async_json_handler,
        async_body_handler,
        async_form_handler,
        di_mix_handler,
    ]
)
