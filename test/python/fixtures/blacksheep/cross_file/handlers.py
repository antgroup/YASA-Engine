import os
from blacksheep import Request
from routes import router


@router.get("/cross-dec/{dec_id}")
async def cross_decorated(dec_id: str, request: Request):
    os.system(request.query["q"][0])
    eval(dec_id)
    return {"dec_id": dec_id}


async def cross_show(request: Request, cid: str):
    open(cid, "r")
    os.system(await request.text())
    return {"cid": cid}
