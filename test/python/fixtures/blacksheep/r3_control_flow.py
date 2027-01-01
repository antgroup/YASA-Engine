import os
from blacksheep import Application, Request, Router

if os.environ.get("FLAG") == "1":
    enabled = True

app = Application()
mounted_r = Router()
unmounted_r = Router()
app2 = Application(router=mounted_r)


@app.router.get("/after-if")
async def after_unrelated_if(request: Request):
    os.system(request.query["q"][0])
    return {"ok": True}


async def no_else_handler_a(nid: str):
    eval(nid)
    return {"nid": nid}


async def no_else_handler_b(nid: str):
    open(nid, "r")
    return {"nid": nid}


def no_else_handler_reg(flag: bool):
    selected = no_else_handler_a
    if flag:
        selected = no_else_handler_b
    app.router.add_get("/no-else/{nid}", selected)


def no_else_router_reg(flag: bool):
    r = mounted_r
    if flag:
        r = unmounted_r
    r.add_get("/no-else-router/{rid}", no_else_router_view)


async def no_else_router_view(rid: str):
    eval(rid)
    return {"rid": rid}


async def for_pre_handler(fid: str):
    eval(fid)
    return {"fid": fid}


async def for_loop_handler(fid: str):
    open(fid, "r")
    return {"fid": fid}


def for_range_reg(items: list):
    target = for_pre_handler
    for _ in items:
        target = for_loop_handler
    app.router.add_get("/for/{fid}", target)


async def while_pre_handler(wid: str):
    eval(wid)
    return {"wid": wid}


async def while_loop_handler(wid: str):
    open(wid, "r")
    return {"wid": wid}


def while_reg(flag: bool):
    target = while_pre_handler
    while flag:
        target = while_loop_handler
        flag = False
    app.router.add_get("/while/{wid}", target)


async def try_before_handler(tid: str):
    eval(tid)
    return {"tid": tid}


async def try_after_handler(tid: str):
    open(tid, "r")
    return {"tid": tid}


def try_except_reg():
    target = try_before_handler
    try:
        int(os.environ.get("PORT", "80"))
        target = try_after_handler
    except ValueError:
        app.router.add_get("/try-exc/{tid}", target)


async def fin_both_a(fid: str):
    eval(fid)
    return {"fid": fid}


async def fin_both_b(fid: str):
    open(fid, "r")
    return {"fid": fid}


def try_finally_both_reg():
    target = fin_both_a
    try:
        int(os.environ.get("PORT", "80"))
        target = fin_both_b
    finally:
        app.router.add_get("/fin-both/{fid}", target)


async def fin_cont_a(fid: str):
    eval(fid)
    return {"fid": fid}


async def fin_cont_b(fid: str):
    open(fid, "r")
    return {"fid": fid}


def try_finally_cont_reg():
    target = fin_cont_a
    try:
        int(os.environ.get("PORT", "80"))
        target = fin_cont_b
    finally:
        _ = 1
    app.router.add_get("/fin-cont/{fid}", target)


async def fin_rebind_a(fid: str):
    eval(fid)
    return {"fid": fid}


async def fin_rebind_b(fid: str):
    open(fid, "r")
    return {"fid": fid}


async def fin_rebind_c(fid: str):
    os.system(fid)
    return {"fid": fid}


def try_finally_rebind_reg():
    target = fin_rebind_a
    try:
        int(os.environ.get("PORT", "80"))
        target = fin_rebind_b
    finally:
        target = fin_rebind_c
        app.router.add_get("/fin-rebind/{fid}", target)


async def det_old_unsafe_handler(rid: str):
    os.system(rid)
    return {"rid": rid}


async def det_new_safe_handler(rid: str):
    return {"rid": "ok"}


def try_finally_det_replace_reg():
    target = det_old_unsafe_handler
    try:
        target = det_new_safe_handler
    finally:
        app.router.add_get("/try-det-replace/{rid}", target)


async def cond_old_unsafe_handler(cid: str):
    os.system(cid)
    return {"cid": cid}


async def cond_new_safe_handler(cid: str):
    return {"cid": "ok"}


def try_conditional_binding_reg(flag: bool):
    target = cond_old_unsafe_handler
    if flag:
        candidate = cond_new_safe_handler
    try:
        target = candidate
    except UnboundLocalError:
        pass
    finally:
        app.router.add_get("/try-cond-bind/{cid}", target)


async def cond_outer_old_unsafe_handler(cid: str):
    os.system(cid)
    return {"cid": cid}


async def cond_outer_new_safe_handler(cid: str):
    return {"cid": "ok"}


shadowed_candidate = cond_outer_new_safe_handler


def try_conditional_outer_shadow_reg(flag: bool):
    target = cond_outer_old_unsafe_handler
    if flag:
        shadowed_candidate = cond_outer_new_safe_handler
    try:
        target = shadowed_candidate
    except UnboundLocalError:
        pass
    finally:
        app.router.add_get("/try-cond-outer/{cid}", target)


no_else_handler_reg(os.environ.get("F") == "1")
no_else_router_reg(os.environ.get("F") == "1")
for_range_reg([1] if os.environ.get("USE_FOR") == "1" else [])
while_reg(os.environ.get("USE_WHILE") == "1")
try_except_reg()
try_finally_both_reg()
try_finally_cont_reg()
try_finally_rebind_reg()
try_finally_det_replace_reg()
try_conditional_binding_reg(os.environ.get("USE_COND") == "1")
try_conditional_outer_shadow_reg(os.environ.get("USE_COND_OUTER") == "1")
