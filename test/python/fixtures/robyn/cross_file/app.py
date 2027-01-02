import os
from robyn import Robyn
from routes import api_router
from handlers import cross_route_handler

app = Robyn(__file__)
app.include_router(api_router)
app.add_route("GET", "/cross/:cmd", cross_route_handler)


@api_router.get("/late-cross")
async def late_cross_handler(request):
    os.system(request.query_params.get("late"))
