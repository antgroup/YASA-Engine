import os
from robyn import Robyn, Request

app = Robyn(__file__)


class DummyRouter:
    def add_route(self, *args, **kwargs):
        pass


def reachable_after_typed_except(request: Request):
    os.system(request.query_params.get("cmd"))


def unreachable_after_inner_finally(request: Request):
    os.system(request.query_params.get("cmd"))


def registered_in_same_finally_after_except_raise(request: Request):
    os.system(request.query_params.get("cmd"))


dummy = DummyRouter()

router_pos = dummy
try:
    try:
        raise ValueError("inner")
    except KeyError:
        pass
    finally:
        router_pos = app
except ValueError:
    router_pos.add_route("GET", "/pos", reachable_after_typed_except)

router_neg = app
try:
    try:
        raise ValueError("inner")
    finally:
        router_neg = dummy
except ValueError:
    router_neg.add_route("GET", "/neg", unreachable_after_inner_finally)

router_fin = dummy
try:
    try:
        raise ValueError("outer")
    except ValueError:
        router_fin = app
        raise
    finally:
        router_fin.add_route("GET", "/same-finally", registered_in_same_finally_after_except_raise)
except ValueError:
    pass
