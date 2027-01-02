import os
import sqlite3
import falcon
import falcon.asgi


class ItemResource:
    def on_get(self, req, resp, item_id):
        conn = sqlite3.connect(":memory:")
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM items WHERE id = " + item_id)

    def on_post(self, req, resp, item_id):
        payload = req.bounded_stream.read()
        eval(payload)

    def on_get_detail(self, req, resp, detail_id):
        cmd = req.get_param("cmd")
        os.system(cmd)


class AsyncResource:
    async def on_get(self, req, resp):
        hdr = req.get_header("X-Path")
        open(hdr)

    async def on_post(self, req, resp):
        body = await req.get_media()
        os.popen(body)


res = ItemResource()
wsgi_app = falcon.App()
wsgi_app.add_route("/items/{item_id}", res)
wsgi_app.add_route("/details/{detail_id}", ItemResource(), suffix="detail")

asgi_app = falcon.asgi.App()
asgi_app.add_route("/async", AsyncResource())
