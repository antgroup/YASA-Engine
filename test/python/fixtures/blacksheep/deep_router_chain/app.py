import os
from blacksheep import Application, Request
from chain_09 import r9

app = Application(router=r9)


@r9.get("/deep/{did}")
async def deep_route_view(did: str, request: Request):
    os.system(request.query["q"][0])
    eval(did)
    return {"did": did}
