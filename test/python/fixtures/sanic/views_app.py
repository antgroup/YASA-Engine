import os
import sqlite3
from sanic import Sanic
from sanic.views import HTTPMethodView

app = Sanic("views_demo")


class ItemView(HTTPMethodView):
    def get(self, request, item_id):
        conn = sqlite3.connect(":memory:")
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM items WHERE id = " + item_id)
        return "ok"

    async def post(self, request):
        body = request.body
        os.system(body)
        return "ok"


def imperative_handler(request):
    hdr = request.headers.get("X-Cmd")
    os.popen(hdr)
    return "ok"


app.add_route(ItemView.as_view(), "/items/<item_id>")
app.add_route(imperative_handler, "/imp")
