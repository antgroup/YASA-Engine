import os
import sqlite3
from quart import Quart, Blueprint, request

app = Quart(__name__)


class FakeQuart:
    def route(self, path):
        def decorator(fn):
            return fn

        return decorator


fake_app = FakeQuart()


@fake_app.route("/fake")
async def fake_route():
    cmd = request.args.get("cmd", "")
    os.system(cmd)
    return "fake"


def plain_helper():
    conn = sqlite3.connect(":memory:")
    cursor = conn.cursor()
    cursor.execute("CREATE TABLE users (id TEXT, name TEXT)")
    os.system("echo ok")
    cursor.execute("SELECT * FROM users WHERE id = ?", ("safe",))
    return "ok"


@app.get("/safe-const")
async def safe_const():
    conn = sqlite3.connect(":memory:")
    cursor = conn.cursor()
    cursor.execute("CREATE TABLE users (id TEXT, name TEXT)")
    os.system("echo static")
    cursor.execute("SELECT * FROM users WHERE id = ?", ("123",))
    return "ok"


@app.get("/safe-rebind/<name>")
async def safe_rebind(name):
    name = "constant"
    os.system(name)
    return name


orphan_bp = Blueprint("orphan", __name__)


@orphan_bp.get("/unmounted")
async def unmounted_route():
    cmd = request.args.get("cmd", "")
    os.system(cmd)
    return "nope"
