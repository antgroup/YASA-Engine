import os
from blacksheep import Application, FromQuery, Request

app = Application()


class CustomModel:
    query = {"x": ["safe"]}


class FakeRequest:
    query = {"x": ["safe"]}


@app.router.get("/non-req-str")
async def req_annotated_str(request: str):
    eval(request)
    return {"ok": True}


@app.router.get("/non-req-model")
async def req_annotated_model(request: CustomModel):
    os.system(request.query["x"][0])
    return {"ok": True}


@app.router.get("/req-as-binder")
async def req_annotated_binder(request: FromQuery[str]):
    os.system(request.value)
    return {"ok": True}


async def frozen_real_req(r: Request):
    os.system(r.query["q"][0])
    return {"ok": True}


Request = FakeRequest


async def frozen_fake_req(r: Request):
    os.system(r.query["q"][0])
    return {"ok": True}


from blacksheep import Request


app.router.add_get("/frozen-real", frozen_real_req)
app.router.add_get("/frozen-fake", frozen_fake_req)


class LocalFromQuery:
    value = "safe"


@app.router.get("/shadow-binder")
async def shadowed_binder(q: LocalFromQuery):
    os.system(q.value)
    return {"ok": True}


async def branch_handler_a(bid: str):
    eval(bid)
    return {"bid": bid}


async def branch_handler_b(bid: str):
    open(bid, "r")
    return {"bid": bid}


def pick_handler(flag: bool):
    if flag:
        selected = branch_handler_a
    else:
        selected = branch_handler_b
    app.router.add_get("/branch/{bid}", selected)


pick_handler(os.environ.get("USE_A") == "1")
