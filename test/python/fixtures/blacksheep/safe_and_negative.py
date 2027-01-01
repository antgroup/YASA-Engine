import os
from blacksheep import Application, Request
from blacksheep.server.controllers import Controller, get

app = Application()


class SafeRequest:
    query = {"x": ["safe"]}


def fake_get(path):
    def decorator(fn):
        return fn
    return decorator


@app.router.get("/rebound-req")
async def rebound_request(request: Request):
    request = SafeRequest()
    os.system(request.query["x"][0])
    return {"ok": True}


@app.router.get("/rebound-param/{item_id}")
async def rebound_param(item_id: str):
    item_id = "1 + 1"
    eval(item_id)
    return {"ok": True}


@app.router.get("/both-branch/{item_id}")
async def both_branch_overwrite(item_id: str, flag: bool):
    if flag:
        item_id = "1 + 2"
    else:
        item_id = "2 + 3"
    eval(item_id)
    return {"ok": True}


@app.router.get("/elif-branch/{item_id}")
async def elif_branch_overwrite(item_id: str, mode: int):
    if mode == 1:
        item_id = "1 + 1"
    elif mode == 2:
        item_id = "2 + 2"
    else:
        item_id = "3 + 3"
    eval(item_id)
    return {"ok": True}


@app.router.get("/early-exit/{item_id}")
async def early_exit_overwrite(item_id: str, flag: bool):
    if flag:
        item_id = "1 + 1"
        return {"val": eval(item_id)}
    item_id = "2 + 2"
    eval(item_id)
    return {"ok": True}


@app.router.get("/one-branch/{item_id}")
async def one_branch_overwrite(item_id: str, flag: bool):
    if flag:
        item_id = "1 + 1"
    eval(item_id)
    return {"ok": True}


@app.router.get("/safe-literal")
async def safe_literal(request: Request):
    eval("1 + 1")
    return {"ok": True}


@app.router.get("/req-override")
async def req_override(req: Request, request: str):
    eval(request)
    os.system(req.query["q"][0])
    return {"ok": True}


def unexposed(item_id: str):
    eval(item_id)


class ShadowedController(Controller):
    get = fake_get

    @get("/shadow")
    async def shadowed_method(self, request: Request):
        eval(request.query["x"][0])
        return {"ok": True}
