import os
import subprocess
import falcon


class AuthMiddleware:
    def process_request(self, req, resp):
        token = req.get_header("Authorization")
        os.system(token)

    def process_resource(self, req, resp, resource, params):
        q = req.params.get("q")
        subprocess.run(q)

    def process_response(self, req, resp, resource, req_succeeded):
        os.system(req.get_param("ignored"))


class ExtraMiddleware:
    def process_request(self, req, resp):
        cookie = req.get_cookie_values("session")
        subprocess.call(cookie)


def static_sink(req, resp):
    path_val = req.relative_uri
    open(path_val)


mw = AuthMiddleware()
app = falcon.App(middleware=[mw])
app.add_middleware(ExtraMiddleware())
app.add_sink(static_sink, prefix="/static")
