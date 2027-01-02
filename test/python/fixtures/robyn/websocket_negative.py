import os
from robyn import Robyn, WebSocket

app = Robyn(__file__)


class FakeWS:
    def __init__(self, target, path):
        self.target = target
        self.path = path

    def on(self, event):
        def deco(fn):
            return fn
        return deco


class FakeApp:
    def add_web_socket(self, endpoint, ws):
        return None


fake_ws = FakeWS(app, "/fake")
unbound_ws = WebSocket(FakeApp(), "/unbound")


@fake_ws.on("message")
def fake_ws_msg(socket, msg):
    os.system(msg)


@unbound_ws.on("message")
def unbound_ws_msg(socket, msg):
    os.system(msg)
