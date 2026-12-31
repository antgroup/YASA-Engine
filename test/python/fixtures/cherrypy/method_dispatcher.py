import os

import cherrypy
import requests


@cherrypy.expose
class ItemAPI:
    def GET(self, item_id):
        os.system(item_id)
        return item_id

    @cherrypy.tools.json_in()
    def POST(self):
        data = cherrypy.request.json
        requests.post(data["target"])
        return "created"

    def PUT(self, item_id):
        open(item_id, "r")
        return "updated"

    def DELETE(self, item_id):
        os.popen(item_id)
        return "deleted"

    def PATCH(self, **kwargs):
        raw = cherrypy.request.params.get("patch", "")
        eval(raw)
        return "patched"

    def HEAD(self, check_cmd):
        os.system(check_cmd)
        return ""

    def OPTIONS(self):
        return "GET,POST,PUT,DELETE,PATCH,HEAD,OPTIONS"

    def _private_helper(self, cmd):
        os.system(cmd)
        return cmd


cherrypy.quickstart(
    ItemAPI(),
    "/items",
    {"/": {"request.dispatch": cherrypy.dispatch.MethodDispatcher()}},
)
