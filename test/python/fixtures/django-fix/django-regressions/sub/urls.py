app_name: str

from django.urls import path
from . import views

urlpatterns: list = [
    path("only-typed/", views.sub_typed_view),
    path("safe/", views.sub_safe_view),
]
