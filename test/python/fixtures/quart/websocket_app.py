import os
import subprocess
from quart import Quart, websocket, websocket as ws

app = Quart(__name__)


@app.websocket("/ws/<channel>")
async def ws_echo(channel):
    msg = await websocket.receive()
    os.system(msg)


@app.websocket("/ws-json")
async def ws_json():
    payload = await ws.receive_json()
    eval(payload)


@app.websocket("/ws-meta")
async def ws_meta():
    tok = websocket.args.get("token")
    subprocess.call(tok)


async def imp_ws_handler():
    hdr = websocket.headers.get("X-WS-Cmd")
    os.system(hdr)


app.add_websocket("/ws-imp", view_func=imp_ws_handler)


@app.before_websocket
async def auth_ws():
    cookie = websocket.cookies.get("session")
    os.popen(cookie)
