import os

import cherrypy


class BaseVerb:
    def GET(self, cmd):
        os.system(cmd)
        return cmd


@cherrypy.expose
class SubMethodExposedFalseVerb(BaseVerb):
    # Per CherryPy MethodDispatcher semantics, dispatch checks `exposed` on the resource,
    # not on individual uppercase verb methods, so GET remains dispatchable.
    pass


SubMethodExposedFalseVerb.GET.exposed = False


@cherrypy.expose
class SubClearedVerb(BaseVerb):
    GET = None


class RevocationController:
    def toggled_off(self, cmd):
        os.system(cmd)
        return cmd

    toggled_off.exposed = True
    toggled_off.exposed = False

    def toggled_on(self, cmd):
        os.system(cmd)
        return cmd

    toggled_on.exposed = False
    toggled_on.exposed = True

    @cherrypy.expose
    def overridden(self, cmd):
        os.system(cmd)
        return cmd

    def overridden(self, cmd):
        os.system(cmd)
        return cmd

    def redef_plain_after_true(self, cmd):
        os.system(cmd)
        return cmd

    redef_plain_after_true.exposed = True

    def redef_plain_after_true(self, cmd):
        os.system(cmd)
        return cmd

    def redef_dec_after_false(self, cmd):
        os.system(cmd)
        return cmd

    redef_dec_after_false.exposed = False

    @cherrypy.expose
    def redef_dec_after_false(self, cmd):
        os.system(cmd)
        return cmd


@cherrypy.expose
class RedefinedVerbResource:
    def GET(self, old_cmd):
        os.system(old_cmd)
        return old_cmd

    def GET(self, new_cmd):
        open(new_cmd, "r")
        return new_cmd


md_cfg = {"/": {"request.dispatch": cherrypy.dispatch.MethodDispatcher()}}
cherrypy.tree.mount(RevocationController(), "/rev")
cherrypy.tree.mount(RedefinedVerbResource(), "/redef", md_cfg)
cherrypy.tree.mount(SubMethodExposedFalseVerb(), "/sub-meth-exp", md_cfg)
cherrypy.tree.mount(SubClearedVerb(), "/sub-clr", md_cfg)
