import cherrypy
from reexport import AliasedController, AliasedResource

app_root = AliasedController()
cherrypy.tree.mount(app_root, "/cross")
cherrypy.quickstart(
    AliasedResource(),
    "/api",
    {"/": {"request.dispatch": cherrypy.dispatch.MethodDispatcher()}},
)
