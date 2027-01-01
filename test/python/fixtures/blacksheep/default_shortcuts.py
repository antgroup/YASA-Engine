import os
from blacksheep import Application, Request, get, post, route

app = Application()


@get("/top/{tid}")
async def shortcut_get(tid: str):
    eval(tid)
    return {"tid": tid}


@post("/top-post")
async def shortcut_post(request: Request):
    open(str(request.url), "r")
    return {"ok": True}


@route("/top-route", methods=["GET"])
async def shortcut_route(request: Request):
    os.system(str(request.scope["path"]))
    return {"ok": True}
