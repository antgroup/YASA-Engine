import os
import requests
from pyramid.view import view_config, view_defaults


@view_defaults(route_name="items", renderer="json")
class ItemViews:
    def __init__(self, request):
        self.request = request

    @view_config(request_method="GET")
    def show(self):
        cmd = self.request.GET.get("cmd")
        os.system(cmd)
        return {"ok": True}

    @view_config(request_method="POST")
    def create(self):
        url = self.request.json_body.get("url")
        requests.post(url)
        return {"ok": True}

    @view_config(request_method="PUT")
    def with_default_param(self, options="echo safe"):
        os.system(options)
        return {"ok": True}


@view_defaults(route_name="custom", renderer="json")
class CustomAttrViews:
    def __init__(self, context, request):
        self.ctx = context
        self.req = request

    @view_config(request_method="POST")
    def update(self):
        expr = self.req.POST["expr"]
        eval(expr)
        return {"ok": True}


@view_config(route_name="cls_attr", attr="detail", renderer="json")
class ClassAttrViews:
    def __init__(self, request):
        self.request = request

    def detail(self):
        path = self.request.matchdict["path"]
        return open(path).read()


@view_defaults(route_name="unregistered_defaults", renderer="json")
class DefaultsOnlyCallable:
    def __init__(self, request):
        self.request = request

    def __call__(self):
        cmd = self.request.params.get("cmd")
        os.system(cmd)
        return {"ok": True}
