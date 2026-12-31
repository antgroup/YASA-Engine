import os

import cherrypy
from cherrypy import request


class SafeReq:
    params = {"k": "safe"}


class SafeController:
    @cherrypy.expose
    def safe_literal(self):
        os.system("echo safe")
        return "ok"

    @cherrypy.expose
    def rebound_param(self, q):
        q = "constant"
        os.system(q)
        return q

    @cherrypy.expose
    def rebound_request(self):
        request = SafeReq()
        os.system(request.params["k"])
        return "ok"

    def unexposed_helper(self, cmd):
        os.system(cmd)
        return cmd


cherrypy.tree.mount(SafeController(), "/safe")
