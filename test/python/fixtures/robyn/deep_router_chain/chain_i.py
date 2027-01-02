import os
from robyn import SubRouter

leaf_router = SubRouter(__file__, prefix="/leaf")


@leaf_router.get("/deep")
def deep_handler(request):
    os.system(request.query_params.get("cmd"))
