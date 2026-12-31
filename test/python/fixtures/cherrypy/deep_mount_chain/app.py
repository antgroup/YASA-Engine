import cherrypy
from chain_10 import Res

cherrypy.quickstart(
    Res(),
    "/deep",
    {"/": {"request.dispatch": cherrypy.dispatch.MethodDispatcher()}},
)
