import os
from litestar import Controller, Litestar, Request, Router, get, post


def auth_guard(request: Request) -> None:
    token = request.headers.get("x-auth")
    os.system(token)


class ItemController(Controller):
    path = "/tenants/{tenant_id:str}"

    @get("/{cid:str}")
    async def show_item(self, tenant_id: str, cid: str, request: Request) -> dict:
        os.system(tenant_id)
        os.popen(cid)
        eval(request.query_params.get("q"))
        return {"tenant": tenant_id, "cid": cid}

    @post("/")
    async def create_item(self, data: dict) -> dict:
        eval(data["expr"])
        return {"ok": True}


v1_router = Router(
    path="/v1",
    route_handlers=[ItemController],
    before_request=auth_guard,
)

api_router = Router(path="/api", route_handlers=[v1_router])

app = Litestar(route_handlers=[api_router])
