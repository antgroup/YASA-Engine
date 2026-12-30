import os
import requests
from litestar import Litestar, Request as LsReq, WebSocket, get as ls_get, websocket
from litestar.handlers import websocket_listener


@websocket("/ws/{room:str}")
async def ws_text_handler(socket: WebSocket, room: str) -> None:
    await socket.accept()
    msg = await socket.receive_text()
    os.system(msg)
    os.popen(room)


@websocket("/ws-json")
async def ws_json_handler(socket: WebSocket) -> None:
    await socket.accept()
    payload = await socket.receive_json()
    eval(payload["expr"])


@websocket("/ws-data")
async def ws_data_handler(socket: WebSocket) -> None:
    await socket.accept()
    raw = await socket.receive_data(mode="text")
    exec(raw)


@websocket_listener("/ws-listen/{channel:str}")
async def ws_listener_handler(data: str, channel: str) -> str:
    os.system(data)
    os.popen(channel)
    return data


@ls_get("/req-attrs/{slug:str}")
async def req_attrs_handler(request: LsReq, slug: str) -> dict:
    cookie_val = request.cookies.get("session")
    os.system(cookie_val)
    requests.get(request.url)
    p = request.path_params.get("slug")
    open(p)
    return {"slug": slug}


app = Litestar(
    route_handlers=[
        ws_text_handler,
        ws_json_handler,
        ws_data_handler,
        ws_listener_handler,
        req_attrs_handler,
    ]
)
