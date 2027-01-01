import os
from blacksheep import Application, Request, Router

router = Router()
app = Application(router=router)


async def imp_get(imp_id: str):
    eval(imp_id)
    return {"imp_id": imp_id}


async def imp_post(request: Request):
    text = await request.text()
    os.system(text)
    return {"ok": True}


async def imp_add(aid: str):
    open(aid, "r")
    return {"aid": aid}


def unexposed_helper(item_id: str, request: Request):
    eval(item_id)
    os.system(request.query["q"][0])


app.router.add_get("/imp/{imp_id}", imp_get)
router.add_post("/imp-post", imp_post)
app.router.add("GET", "/imp-add/{aid}", imp_add)
