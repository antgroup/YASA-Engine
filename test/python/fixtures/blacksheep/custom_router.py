import os
from blacksheep import Application, Request, Router

router = Router()
app = Application(router=router)


@router.get("/r/{name}")
async def router_get_view(name: str, request: Request):
    os.system(request.cookies["c"])
    eval(name)
    return {"name": name}


@app.router.post("/upload")
async def upload_files(request: Request):
    files = await request.files()
    if files:
        open(files[0].file_name.decode("utf-8"), "r")
    return {"ok": True}


@app.router.get("/hdrs")
async def list_headers(request: Request):
    hdrs = request.get_headers(b"x-a")
    if hdrs:
        os.system(hdrs[0].decode("utf-8"))
    return {"ok": True}
