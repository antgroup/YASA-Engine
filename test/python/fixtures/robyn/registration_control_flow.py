import os
from robyn import Robyn, Request

app = Robyn(__file__)


class DummyRouter:
    def add_route(self, *args, **kwargs):
        pass


def reg_cond_handler(request: Request):
    os.system(request.query_params.get("cmd"))


def reg_try_nested_handler(request: Request):
    eval(request.body)


def reg_finally_handler(request: Request):
    os.system(request.headers.get("x-fin"))


cond = os.environ.get("COND")
router_ref = app
if cond:
    router_ref = DummyRouter()
router_ref.add_route("GET", "/cond", reg_cond_handler)

try:
    if cond:
        reg_ref = app
        raise ValueError("boom")
except ValueError:
    reg_ref.add_route("POST", "/nested-try", reg_try_nested_handler)
finally:
    app.add_route("GET", "/finally", reg_finally_handler)
