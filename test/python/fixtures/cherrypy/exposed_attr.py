import os

import cherrypy


class ExposedRoot:
    def dynamic(self, cmd):
        os.system(cmd)
        return cmd

    dynamic.exposed = True

    def external(self, path):
        open(path, "r")
        return path

    def disabled(self, cmd):
        os.system(cmd)
        return cmd

    disabled.exposed = False


class ClassExposedResource:
    exposed = True

    def GET(self, item_id):
        os.popen(item_id)
        return item_id


class BusinessModel:
    # Unrelated business object using same attribute name `exposed` (must not be registered).
    exposed = True

    def export_data(self, cmd):
        os.system(cmd)
        return cmd

    export_data.exposed = True


def fn_handler(expr):
    eval(expr)
    return expr


dyn_root = ExposedRoot()
ExposedRoot.external.exposed = True
fn_handler.exposed = True
dyn_root.fn_handler = fn_handler
cherrypy.tree.mount(dyn_root, "/dyn")
cherrypy.tree.mount(
    ClassExposedResource(),
    "/res",
    {"/": {"request.dispatch": cherrypy.dispatch.MethodDispatcher()}},
)
