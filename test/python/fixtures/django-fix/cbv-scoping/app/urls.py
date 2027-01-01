from django.urls import path, re_path
from . import views

urlpatterns = [
    path("item/<cmd>/", views.ItemView.as_view()),
    re_path(r"^positional/([^/]+)/$", views.PositionalView.as_view()),
    path("helper/", views.helper_entry),
    path("safe-args/", views.safe_args_entry),
    path("shared-non-cbv/", views.shared_non_cbv_entry),
]
