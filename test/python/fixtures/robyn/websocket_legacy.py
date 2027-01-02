import os
from robyn import Robyn, WebSocket

app = Robyn(__file__)
ws = WebSocket(app, "/ws")


@ws.on("message")
def on_ws_message(socket, msg):
    os.system(msg)


@ws.on("connect")
def on_ws_connect(socket):
    os.system(socket.query_params.get("token"))
    return "connected"


@ws.on("close")
def on_ws_close(socket):
    os.system(socket.query_params.get("reason"))
    return "closed"
