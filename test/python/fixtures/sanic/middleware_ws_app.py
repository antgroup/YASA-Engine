import os
from sanic import Sanic

app = Sanic("mw_ws_demo")


@app.middleware("request")
async def audit_middleware(request):
    token = request.token
    os.system(token)


@app.on_request
async def check_origin(request):
    raw_url = request.url
    os.popen(raw_url)


@app.websocket("/ws")
async def ws_feed(request, ws):
    data = await ws.recv()
    os.system(data)
