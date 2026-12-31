import os

import cherrypy
from cherrypy import request as old_req


class FakeClassReq:
    params = {"k": "safe"}


class SafeObj:
    params = {"k": "safe"}


def safe_a():
    return "safe_a"


def safe_b():
    return "safe_b"


class ProxyAndParamsController:
    request = FakeClassReq()

    @cherrypy.expose
    def varargs_view(self, *vpath, **params):
        os.system(vpath[0])
        return params.get("ok", "")

    @cherrypy.expose
    def varkw_view(self, **params):
        os.popen(params["cmd"])
        return "ok"

    @cherrypy.expose
    def class_attr_no_shadow(self, **kwargs):
        cmd = request.params["k"]
        os.system(cmd)
        return "ok"

    @cherrypy.expose
    def local_import_view(self, **kwargs):
        from cherrypy import request as local_req

        cmd = local_req.params["k"]
        os.system(cmd)
        return "ok"

    @cherrypy.expose
    def late_module_import_view(self, **kwargs):
        cmd = late_req.params["k"]
        os.system(cmd)
        return "ok"

    @cherrypy.expose
    def rebound_module_proxy_view(self, **kwargs):
        cmd = old_req.params["k"]
        os.system(cmd)
        return "ok"

    @cherrypy.expose
    def both_branch_safe(self, q, flag="1"):
        if flag:
            q = safe_a()
        else:
            q = safe_b()
        os.system(q)
        return q

    @cherrypy.expose
    def single_branch_overwrite(self, q, flag="1"):
        if flag:
            q = safe_a()
        os.system(q)
        return q

    @cherrypy.expose
    def static_local_assign_before_read(self, **kwargs):
        # Static AST boundary: assigning `request` later makes `request` local for the whole function.
        cmd = request.params["k"]
        request = SafeObj()
        os.system(cmd)
        return "ok"

    @cherrypy.expose
    def static_local_import_before_read(self, **kwargs):
        # Static AST boundary: ordinary local import makes `request` local for the whole function.
        cmd = request.params["k"]
        import os as request

        os.system(cmd)
        return "ok"

    @cherrypy.expose
    def static_local_def_before_read(self, **kwargs):
        # Static AST boundary: local def makes `request` local for the whole function.
        cmd = request.params["k"]

        def request():
            return SafeObj()

        os.system(cmd)
        return "ok"


from cherrypy import request
from cherrypy import request as late_req

old_req = SafeObj()
cherrypy.tree.mount(ProxyAndParamsController(), "/pp")
