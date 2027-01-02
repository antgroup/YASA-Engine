import os


class Robyn:
    def __init__(self, file):
        self.file = file

    def get(self, path):
        def deco(fn):
            return fn
        return deco

    def post(self, path):
        def deco(fn):
            return fn
        return deco


class SubRouter:
    def __init__(self, file, prefix=""):
        self.prefix = prefix

    def get(self, path):
        def deco(fn):
            return fn
        return deco


app = Robyn(__file__)
router = SubRouter(__file__, prefix="/fake")


@app.get("/not-robyn")
def not_robyn_handler(request):
    os.system(request.query_params.get("cmd"))


@router.get("/not-robyn-router")
def not_robyn_router_handler(request):
    eval(request.body)
