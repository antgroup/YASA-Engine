import os
from sanic import Sanic


class FakeApp:
    def route(self, path):
        def decorator(fn):
            return fn
        return decorator

    def get(self, path):
        def decorator(fn):
            return fn
        return decorator


fake = FakeApp()


@fake.route("/not-sanic")
def fake_handler(request):
    os.system(request.args.get("cmd"))


@fake.get("/not-sanic-2")
def fake_dict_handler(data):
    val = data.get("key")
    os.system(val)


app = Sanic("safe_demo")


@app.middleware("response")
async def response_mw(request, response):
    os.system(request.args.get("x"))


@app.get("/const")
async def safe_const(request):
    os.system("echo hello")
    return "ok"


@app.get("/reassigned/<item_id>")
async def safe_reassigned(request, item_id):
    item_id = "fixed_value"
    os.system(item_id)
    return "ok"
