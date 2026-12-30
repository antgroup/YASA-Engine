from litestar import Litestar, get, post, Router, Controller
from litestar.di import Provide
import os

def provider():
    return "constant"

@get("/query")
def query(q: str, request, db: str):
    os.system(q)
    os.system(request.query_params.get("q"))
    os.system(request.headers.get("x"))
    os.system(request.cookies.get("x"))
    os.system(db)
    os.system(request.app)
    os.system("constant")

@post("/json")
async def body(request, data: dict):
    os.system(data["key"])
    os.system(await request.json())
    os.system(await request.body())

@get("/unmounted")
def unmounted(q: str):
    os.system(q)

class Users(Controller):
    @get("/{user:str}")
    def user(self, user: str):
        os.system(user)

router = Router(path="/api", route_handlers=[query, body, Users])
app = Litestar(route_handlers=[router], dependencies={"db": Provide(provider)})

from litestar import websocket
from litestar.di import NamedDependency
from litestar.response import Redirect, File

def helper(value):
    return value + "suffix"

@get("/alias")
def alias_route(request, static: NamedDependency[str], q: str):
    alias = request
    os.system(helper(alias.query_params.get("q")))
    os.system(static)
    os.system(q)
    alias = object()
    os.system(alias.query_params.get("q"))
    os.system(request.state)
    os.system(request.app)

@get("/sql")
def sql(q: str):
    cursor.execute(q)
    cursor.execute("SELECT * FROM users WHERE name = ?", (q,))
    open(q)
    Redirect(q)
    File(q)
    Redirect("/safe")

@websocket("/ws")
async def ws(socket):
    os.system(await socket.receive_text())
    os.system(socket.app)

app.register(alias_route)
app.register(sql)
app.register(ws)
