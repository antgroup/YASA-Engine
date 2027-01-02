import os
from robyn import SubRouter

api_router = SubRouter(__file__, prefix="/api")


@api_router.get("/items")
async def cross_items(request):
    os.system(request.query_params.get("item"))
