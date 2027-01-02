import os
from robyn import Robyn, SubRouter

app = Robyn(__file__)
api = SubRouter(__file__, prefix="/api")
v1 = SubRouter(__file__, prefix="/v1")
orphan = SubRouter(__file__, prefix="/orphan")


@api.get("/ping")
async def api_ping(request):
    os.system(request.query_params.get("host"))


@v1.post("/exec")
def v1_exec(request):
    eval(request.body)


@orphan.get("/never")
async def orphan_handler(request):
    os.system(request.query_params.get("cmd"))


api.include_router(v1)


@v1.get("/v1-late")
def v1_late(request):
    os.system(request.query_params.get("late"))


app.include_router(api)


@api.get("/api-late")
def api_late(request):
    os.system(request.query_params.get("late"))


rebound = SubRouter(__file__, prefix="/rebound")
rebound = object()


def unused_factory(target_app):
    @target_app.get("/unused")
    def unused_local(request):
        os.system(request.query_params.get("cmd"))


def register_routes(target_app):
    @target_app.get("/factory-mounted")
    def factory_mounted(request):
        os.system(request.query_params.get("cmd"))


register_routes(app)
