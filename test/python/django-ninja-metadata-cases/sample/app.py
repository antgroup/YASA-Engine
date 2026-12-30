from ninja import NinjaAPI
from .views import router as views_router

api = NinjaAPI()
api.add_router('/views', views_router)
