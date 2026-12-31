import os
from pyramid.config import Configurator


def old_view(request):
    os.system(request.params.get("cmd"))
    return {"version": "old"}


def new_view(request):
    os.system(request.params.get("cmd"))
    return {"version": "new"}


def stale_view(request):
    os.system(request.params.get("cmd"))
    return {"version": "stale"}


selected = old_view
to_drop = stale_view


def make_late_app():
    config = Configurator()
    config.add_route("detail", "/detail")
    config.add_route("drop", "/drop")
    config.add_view(selected, route_name="detail", renderer="json")
    config.add_view(to_drop, route_name="drop", renderer="json")
    return config.make_wsgi_app()


selected = new_view
to_drop = None
