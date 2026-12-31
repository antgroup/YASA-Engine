import os

import cherrypy


class CrossController:
    @cherrypy.expose
    def run(self, cmd):
        os.system(cmd)
        return cmd


@cherrypy.expose
class CrossDispatchResource:
    def GET(self, name):
        open(name, "r")
        return name
