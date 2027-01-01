app_name: str
handler404: str

from django.urls import path
from . import views

urlpatterns: list = [
    path("typed/", views.typed_view),
]

urlpatterns += [
    path("aug/", views.aug_view),
]

urlpatterns = urlpatterns + [
    path("plain/", views.plain_view),
    path("safe/", views.safe_view),
]
