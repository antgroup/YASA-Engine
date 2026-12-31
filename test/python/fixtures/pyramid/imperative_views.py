import os
import requests
from pyramid.config import Configurator
import pyramid.config as pc


def imperative_func(request):
    cmd = request.params.get("cmd")
    os.system(cmd)
    return {"ok": True}


def imperative_kw_func(context, request):
    url = request.GET.get("url")
    requests.get(url)
    return {"ok": True}


class ImperativeViews:
    def __init__(self, request):
        self.request = request

    def show(self):
        expr = self.request.json.get("expr")
        eval(expr)
        return {"ok": True}


def make_app():
    config = Configurator()
    config.add_route("imp_func", "/imp/func")
    config.add_route("imp_kw", "/imp/kw")
    config.add_route("imp_cls", "/imp/cls")
    config.add_view(imperative_func, route_name="imp_func", renderer="json")
    config.add_view(view=imperative_kw_func, route_name="imp_kw", renderer="json")
    config.add_view(ImperativeViews, attr="show", route_name="imp_cls", renderer="json")

    cfg_alias = pc.Configurator()
    cfg_alias.add_route("alias_route", "/alias")
    return config.make_wsgi_app()
