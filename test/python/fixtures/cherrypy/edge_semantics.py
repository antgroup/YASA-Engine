import os

import cherrypy as cp
from cherrypy import expose
from cherrypy import request as req


def fake_expose(fn):
    return fn


def get_safe_value():
    return "safe"


class BaseController:
    def GET(self, cmd):
        os.system(cmd)
        return cmd


@cp.expose
class FrozenSub(BaseController):
    pass


class BaseController:
    def GET(self, cmd):
        return cmd


class AliasController:
    @expose
    def before_shadow(self, **kwargs):
        cmd = req.params["k"]
        os.system(cmd)
        return "ok"

    def expose(fn):
        return fn

    @expose
    def after_shadow(self, cmd):
        os.system(cmd)
        return cmd


expose = fake_expose


class ShadowedController:
    @expose
    def ignored_when_shadowed(self, cmd):
        os.system(cmd)
        return cmd


from cherrypy import expose


class RestoredController:
    @expose
    def restored_view(self, cmd):
        os.system(cmd)
        return cmd

    @expose
    def shadowed_param_call(self, q):
        q = get_safe_value()
        os.system(q)
        return q

    @expose
    def transformed_param(self, q):
        q = q.strip()
        os.system(q)
        return q


md_cfg = {"/": {"request.dispatch": cp.dispatch.MethodDispatcher()}}
cp.tree.mount(FrozenSub(), "/sub", md_cfg)
cp.tree.mount(AliasController(), "/alias")
cp.tree.mount(RestoredController(), "/restored")
