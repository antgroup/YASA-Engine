import os

import cherrypy


@cherrypy.expose
class BothExposedAndDispatcher:
    def GET(self, cmd):
        os.system(cmd)
        return cmd


@cherrypy.expose
class ExposedOnlyNoDispatcher:
    def GET(self, cmd):
        os.system(cmd)
        return cmd


class DispatcherOnlyNotExposed:
    def GET(self, cmd):
        os.system(cmd)
        return cmd


class NeitherExposedNorDispatcher:
    def GET(self, cmd):
        os.system(cmd)
        return cmd


@cherrypy.expose
class WrongConfigKeyResource:
    def GET(self, cmd):
        os.system(cmd)
        return cmd


@cherrypy.expose
class ReassignedConfigResource:
    def GET(self, cmd):
        os.system(cmd)
        return cmd


@cherrypy.expose
class ElseBranchResource:
    def GET(self, cmd):
        os.system(cmd)
        return cmd


@cherrypy.expose
class BothEnabledCfgResource:
    def GET(self, cmd):
        os.system(cmd)
        return cmd


@cherrypy.expose
class BothDisabledCfgResource:
    def GET(self, cmd):
        os.system(cmd)
        return cmd


@cherrypy.expose
class OneEnabledCfgResource:
    def GET(self, cmd):
        os.system(cmd)
        return cmd


@cherrypy.expose
class CfgAliasResource:
    def GET(self, cmd):
        os.system(cmd)
        return cmd


md_config = {"/": {"request.dispatch": cherrypy.dispatch.MethodDispatcher()}}
wrong_config = {"/": {"custom.tool": cherrypy.dispatch.MethodDispatcher()}}

cherrypy.tree.mount(BothExposedAndDispatcher(), "/both", md_config)
cherrypy.tree.mount(ExposedOnlyNoDispatcher(), "/exposed-only")
cherrypy.tree.mount(DispatcherOnlyNotExposed(), "/dispatch-only", md_config)
cherrypy.tree.mount(NeitherExposedNorDispatcher(), "/neither")
cherrypy.tree.mount(WrongConfigKeyResource(), "/wrong-key", wrong_config)

reassigned_cfg = {"/": {"request.dispatch": cherrypy.dispatch.MethodDispatcher()}}
reassigned_cfg = {}
cherrypy.tree.mount(ReassignedConfigResource(), "/reassigned", reassigned_cfg)

use_alt = os.environ.get("CHERRYPY_USE_ALT") == "1"
if use_alt:
    cherrypy.tree.mount(NeitherExposedNorDispatcher(), "/if-branch")
else:
    cherrypy.tree.mount(ElseBranchResource(), "/else-branch", md_config)

flag = os.environ.get("CHERRYPY_CFG_FLAG") == "1"

both_enabled_cfg = {}
if flag:
    both_enabled_cfg = md_config
else:
    both_enabled_cfg = md_config
cherrypy.tree.mount(BothEnabledCfgResource(), "/both-enabled", both_enabled_cfg)

both_disabled_cfg = md_config
if flag:
    both_disabled_cfg = {}
else:
    both_disabled_cfg = {}
cherrypy.tree.mount(BothDisabledCfgResource(), "/both-disabled", both_disabled_cfg)

one_enabled_cfg = {}
if flag:
    one_enabled_cfg = md_config
else:
    one_enabled_cfg = {}
cherrypy.tree.mount(OneEnabledCfgResource(), "/one-enabled", one_enabled_cfg)

cfg_alias = md_config
md_config = {}
cherrypy.tree.mount(CfgAliasResource(), "/cfg-alias", cfg_alias)
