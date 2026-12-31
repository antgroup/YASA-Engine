import os

import cherrypy


@cherrypy.expose
class DeepResource:
    def GET(self, item):
        os.system(item)
        return item
