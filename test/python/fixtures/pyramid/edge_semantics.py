import os
from types import SimpleNamespace
from pyramid.view import view_config


def fake_view_config(route_name=None, renderer=None):
    def wrap(fn):
        return fn
    return wrap


# Re-import overrides genuine view_config with non-Pyramid callable.
from unittest.mock import MagicMock as view_config


@view_config(route_name="shadowed_after_reimport", renderer="json")
def shadowed_after_reimport(request):
    os.system(request.params.get("cmd"))
    return {"ok": True}


# Assignment overrides genuine view_config with local fake decorator.
view_config = fake_view_config


@view_config(route_name="shadowed_after_reassign", renderer="json")
def shadowed_after_reassign(request):
    os.system(request.params.get("cmd"))
    return {"ok": True}


# Re-import restores genuine Pyramid view_config.
from pyramid.view import view_config


@view_config(route_name="restored_view", renderer="json")
def restored_view(request):
    os.system(request.params.get("cmd"))
    return {"ok": True}


def local_config_app():
    from pyramid.config import Configurator

    cfg = Configurator()
    cfg.add_route("local_cfg", "/local_cfg")
    cfg.add_view(local_cfg_target, route_name="local_cfg", renderer="json")
    return cfg.make_wsgi_app()


def local_cfg_target(request):
    os.system(request.GET.get("cmd"))
    return {"ok": True}


def local_shadowed_config_app():
    from types import SimpleNamespace as Configurator

    fake_cfg = Configurator(add_view=lambda *args, **kwargs: None)
    fake_cfg.add_view(never_registered_target, route_name="fake", renderer="json")
    return fake_cfg


def never_registered_target(request):
    os.system(request.GET.get("cmd"))
    return {"ok": True}


def aliased_detail(request):
    os.system(request.params.get("cmd"))
    return {"ok": True}


selected_view = aliased_detail
aliased_detail = None


# Static AST edge case: verifies explicit invalidation (`dropped_view = None`)
# prevents registration of the earlier function binding.
def dropped_view(request):
    os.system(request.params.get("cmd"))
    return {"ok": True}


dropped_view = None


class AliasedViews:
    def __init__(self, request):
        self.request = request

    def show_alias(self):
        os.system(self.request.GET.get("cmd"))
        return {"ok": True}


SelectedViews = AliasedViews


def make_alias_app():
    from pyramid.config import Configurator

    cfg = Configurator()
    cfg.add_route("selected", "/selected")
    cfg.add_route("dropped", "/dropped")
    cfg.add_route("sel_cls", "/sel_cls")
    cfg.add_view(selected_view, route_name="selected", renderer="json")
    cfg.add_view(dropped_view, route_name="dropped", renderer="json")
    cfg.add_view(SelectedViews, attr="show_alias", route_name="sel_cls", renderer="json")
    return cfg.make_wsgi_app()


class ClassBodyShadowViews:
    def __init__(self, request):
        self.request = request

    @view_config(route_name="before_cls_shadow", renderer="json")
    def before_shadow(self):
        os.system(self.request.params.get("cmd"))
        return {"ok": True}

    view_config = fake_view_config

    @view_config(route_name="after_cls_shadow", renderer="json")
    def after_shadow(self):
        os.system(self.request.params.get("cmd"))
        return {"ok": True}


class FrozenBaseViews:
    def __init__(self, request):
        self.request = request

    def inherited_action(self):
        os.system(self.request.params.get("cmd"))
        return {"ok": True}


class FrozenSubViews(FrozenBaseViews):
    pass


class FrozenBaseViews:
    def __init__(self):
        pass

    def inherited_action(self):
        os.system("echo safe")
        return {"ok": True}


def make_frozen_super_app():
    from pyramid.config import Configurator

    cfg = Configurator()
    cfg.add_route("frozen", "/frozen")
    cfg.add_view(FrozenSubViews, attr="inherited_action", route_name="frozen", renderer="json")
    return cfg.make_wsgi_app()


@view_config(route_name="init_overwritten", renderer="json", attr="run")
class InitOverwriteViews:
    def __init__(self, request):
        self.request = request
        self.request = SimpleNamespace(params={"cmd": "echo safe"})

    def run(self):
        os.system(self.request.params.get("cmd"))
        return {"ok": True}


@view_config(route_name="init_param_overwritten", renderer="json", attr="run_param")
class InitParamOverwriteViews:
    def __init__(self, request):
        request = SimpleNamespace(params={"cmd": "echo safe"})
        self.request = request

    def run_param(self):
        os.system(self.request.params.get("cmd"))
        return {"ok": True}
