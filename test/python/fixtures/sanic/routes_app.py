import os
import sqlite3
from sanic import Sanic

app = Sanic("routes_demo")


@app.route("/cmd")
async def run_cmd(request):
    cmd = request.args.get("cmd")
    os.system(cmd)
    return "ok"


@app.post("/eval")
async def eval_expr(request):
    payload = request.json
    eval(payload)
    return "ok"


@app.get("/users/<user_id>")
async def get_user(request, user_id):
    conn = sqlite3.connect(":memory:")
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE id = " + user_id)
    return "ok"


@app.post("/read")
def read_file(request):
    target = request.form["path"]
    open(target)
    return "ok"
