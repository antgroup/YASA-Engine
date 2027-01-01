from django.urls import include, path, re_path
from .views import direct_view
from . import views

urlpatterns = [
    path("direct/", direct_view),
    path(route="kw/", view=views.keyword_view),
    re_path(r"^regex/(?P<cmd>[a-z]+)/$", views.regex_view),
    path("sub/", include("sub.urls")),
    path("included/", include("sub.routes")),
]
