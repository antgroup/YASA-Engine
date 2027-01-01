import os
from blacksheep import Application, Request, get

app = Application()


@app.router.get("/shadow/{item_id}")
async def shadow_route(request: Request, item_id: str):
    os.system(request.query["q"][0])
    eval(item_id)
    return {"item_id": item_id}


@get("/shadow-shortcut/{name}")
async def shadow_shortcut(name: str):
    eval(name)
    return {"name": name}
