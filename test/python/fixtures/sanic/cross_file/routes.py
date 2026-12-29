import os
from sanic import Blueprint

bp = Blueprint("users", url_prefix="/users")


@bp.get("/profile/<uid>")
async def profile(request, uid):
    os.system(uid)
    return "ok"
