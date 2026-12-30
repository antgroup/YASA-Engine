import os
import sqlite3
from litestar import Litestar, Request, WebSocket, get as ls_get, websocket
from litestar.di import Provide


def get(path):
    def decorator(fn):
        return fn
    return decorator


@get("/not-litestar")
def fake_get_handler(cmd: str):
    os.system(cmd)
    return cmd


class FakeRequest:
    query_params = {"k": "safe"}


class FakeSocket:
    def receive_text(self):
        return "safe"


def get_service() -> str:
    return "internal-service"


def after_hook(response):
    os.system(response)
    return response


def sanitize_value(value: str) -> str:
    return "sanitized"


@ls_get("/unmounted")
def unmounted_handler(cmd: str) -> str:
    os.system(cmd)
    return cmd


@ls_get("/const")
async def safe_const(request: Request) -> str:
    os.system("echo safe")
    return "ok"


@ls_get("/reassigned/{item_id:str}")
async def safe_reassigned(item_id: str) -> str:
    item_id = "fixed_value"
    os.system(item_id)
    return "ok"


@ls_get("/di")
async def safe_di(svc: str = Provide(get_service)) -> str:
    os.system(svc)
    return "ok"


@ls_get("/di-map", dependencies={"svc": Provide(get_service)})
async def safe_di_map(svc: str) -> str:
    os.system(svc)
    return "ok"


@ls_get("/req-rebound")
async def safe_req_rebound(request: Request) -> str:
    request = FakeRequest()
    os.system(request.query_params.get("k"))
    return "ok"


@websocket("/ws-rebound")
async def safe_ws_rebound(socket: WebSocket) -> None:
    socket = FakeSocket()
    msg = socket.receive_text()
    os.system(msg)


@ls_get("/sql-param")
async def safe_sql_param(q: str) -> str:
    conn = sqlite3.connect(":memory:")
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM items WHERE name = ?", (q,))
    return "ok"


@ls_get("/noop")
async def safe_noop(q: str) -> str:
    return q


@ls_get("/sanitized")
async def safe_sanitized(q: str) -> str:
    cleaned = sanitize_value(q)
    os.system(cleaned)
    return cleaned


app = Litestar(
    route_handlers=[
        safe_const,
        safe_reassigned,
        safe_di,
        safe_di_map,
        safe_req_rebound,
        safe_ws_rebound,
        safe_sql_param,
        safe_noop,
        safe_sanitized,
    ],
    after_request=after_hook,
)
