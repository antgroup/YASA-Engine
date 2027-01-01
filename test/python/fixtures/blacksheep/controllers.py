import os
from blacksheep import FromJSON, Request
from blacksheep.server.controllers import Controller, get, post


class BaseApiController(Controller):
    pass


class ItemsController(BaseApiController):
    @get("/items/{item_id}")
    async def get_item(self, item_id: str, request: Request):
        eval(item_id)
        os.system(request.query["q"][0])
        return {"item_id": item_id}

    @post("/items")
    async def create_item(self, body: FromJSON[dict]):
        cmd = str(body.value.get("cmd", ""))
        os.system(cmd)
        return {"ok": True}

    def internal_helper(self, request: Request):
        eval(request.query["x"][0])
