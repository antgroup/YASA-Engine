import os
from blacksheep import Application, Request, get
from blacksheep.server.controllers import Controller, get as ctrl_get

app = Application()


@app.router.get("/pkg-shadow/{item_id}")
async def pkg_shadow_route(request: Request, item_id: str):
    os.system(request.query["q"][0])
    eval(item_id)
    return {"item_id": item_id}


@get("/pkg-shortcut/{name}")
async def pkg_shadow_shortcut(name: str):
    eval(name)
    return {"name": name}


class PkgShadowController(Controller):
    @ctrl_get("/pkg-ctrl/{cid}")
    async def pkg_ctrl_view(self, cid: str):
        eval(cid)
        return {"cid": cid}
