from pyramid.config import Configurator
from .views import CrossViews
from . import views


def build_app():
    config = Configurator()
    config.add_route("detail", "/detail")
    config.add_route("edit", "/edit")
    config.add_view(views.detail, route_name="detail", renderer="json")
    config.add_view(CrossViews, attr="edit", route_name="edit", renderer="json")
    return config.make_wsgi_app()
