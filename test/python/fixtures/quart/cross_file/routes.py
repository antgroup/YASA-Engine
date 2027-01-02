import os
from quart import Blueprint, request, websocket

api_bp = Blueprint("api", __name__)
orphan_bp = Blueprint("orphan", __name__)


@api_bp.get("/run/<name>")
async def bp_run(tenant, name):
    os.system(name)
    return tenant


@api_bp.get("/tenant")
async def bp_tenant(tenant):
    os.system(tenant)
    return tenant


@api_bp.websocket("/stream")
async def bp_stream(tenant):
    msg = await websocket.receive()
    eval(msg)
    return tenant


@api_bp.before_request
async def bp_before():
    user = request.headers.get("X-User", "")
    os.popen(user)


@orphan_bp.get("/secret")
async def orphan_secret():
    cmd = request.args.get("cmd", "")
    os.system(cmd)
    return "nope"
