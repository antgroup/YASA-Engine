import os
from blacksheep import Application, Request, Router

mounted_router = Router()
unmounted_router = Router()
alias_router = mounted_router
app = Application(router=alias_router)


@mounted_router.get("/mounted/{mid}")
async def mounted_route(mid: str, request: Request):
    eval(mid)
    os.system(request.query["q"][0])
    return {"mid": mid}


@unmounted_router.get("/unmounted/{uid}")
async def unmounted_route(uid: str, request: Request):
    eval(uid)
    os.system(request.query["q"][0])
    return {"uid": uid}


mounted_router = Router()


@mounted_router.get("/reassigned/{rid}")
async def reassigned_unmounted_route(rid: str):
    eval(rid)
    return {"rid": rid}


@alias_router.get("/still-mounted/{sid}")
async def alias_still_mounted(sid: str):
    open(sid, "r")
    return {"sid": sid}
