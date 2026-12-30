import os
import sqlite3
import falcon


class FakeApp:
    def add_route(self, uri, resource, suffix=None):
        return None


class FakeResource:
    def on_get(self, req, resp):
        os.system(req.get_param("cmd"))


fake = FakeApp()
fake.add_route("/fake", FakeResource())


class SafeResource:
    def on_get(self, req, resp, item_id, mode="readonly"):
        os.system(mode)
        os.system(resp.text)
        os.system(req.context.user)
        os.system(req.env.get("PATH"))
        os.system(req.method)
        os.system(req.scheme)
        os.system(req.protocol)
        os.system("echo safe")

        conn = sqlite3.connect(":memory:")
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM items WHERE id = ?", (item_id,))

    def on_post(self, req, resp, item_id):
        item_id = "fixed_value"
        os.system(item_id)

        def inner(req):
            os.system(req.get_param("x"))

        inner({"get_param": lambda k: "safe"})
        fn = lambda req: os.system(req.params.get("y"))
        fn({"params": {"y": "safe"}})


app = falcon.App()
app.add_route("/safe/{item_id:int}", SafeResource())
