import subprocess
from sanic import Sanic, Blueprint

app = Sanic("bp_demo")
bp_a = Blueprint("bp_a", url_prefix="/a")
bp_b = Blueprint("bp_b", url_prefix="/b")


@bp_a.get("/ping")
async def ping_a(request):
    host = request.args.get("host")
    subprocess.run(host)
    return "ok"


@bp_b.delete("/rm/<target>")
async def delete_b(request, target):
    subprocess.call(target)
    return "ok"


api = Blueprint.group(bp_a, bp_b, url_prefix="/api")
app.blueprint(api)
