import os
import tornado.web


class GetArgHandler(tornado.web.RequestHandler):
    def prepare(self):
        self.user = self.get_argument("user")

    def get(self):
        os.system(self.user)


class HeaderHandler(tornado.web.RequestHandler):
    def prepare(self):
        self.token = self.request.headers.get("X-Token")

    def get(self):
        os.system(self.token)


class QueryArgsHandler(tornado.web.RequestHandler):
    def prepare(self):
        self.q = self.request.query_arguments

    def get(self):
        cmd = self.q["cmd"][0].decode("utf-8")
        os.system(cmd)


class BodyArgsHandler(tornado.web.RequestHandler):
    def prepare(self):
        self.raw = self.request.body_arguments

    def post(self):
        cmd = self.raw["cmd"][0].decode("utf-8")
        os.system(cmd)


class UriHandler(tornado.web.RequestHandler):
    def prepare(self):
        self.uri = self.request.uri

    def get(self):
        os.system(self.uri)
