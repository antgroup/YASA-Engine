from django.urls import path
from . import views

urlpatterns = [
    path("from-include/", views.sub_included_view),
]
