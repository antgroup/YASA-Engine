import os
from types import SimpleNamespace
from pyramid.view import view_config
from pyramid.config import Configurator


def undecorated_helper(request):
    os.system(request.params.get("cmd"))
    return {"ok": True}


@view_config(route_name="safe_literal", renderer="json")
def safe_literal_view(request):
    os.system("echo safe")
    return {"ok": True, "path": request.path}


@view_config(route_name="rebound_request", renderer="json")
def rebound_request_view(request):
    request = SimpleNamespace(params={"cmd": "echo safe"})
    cmd = request.params.get("cmd")
    os.system(cmd)
    return {"ok": True}


def shadowed_config_app():
    class Configurator:
        def add_view(self, view, route_name=None):
            return (view, route_name)

    fake_cfg = Configurator()
    fake_cfg.add_view(undecorated_helper, route_name="fake")
    return fake_cfg


def shadowed_decorator():
    def view_config(route_name=None):
        def inner(fn):
            return fn
        return inner

    @view_config(route_name="fake")
    def fake_view(request):
        os.system(request.params.get("cmd"))
        return {"ok": True}

    return fake_view
