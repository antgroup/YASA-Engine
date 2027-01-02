import os
import tornado.web


class SafeLiteralHandler(tornado.web.RequestHandler):
    def prepare(self):
        self.user = "safe"

    def get(self):
        os.system(self.user)


class OverwrittenSafeHandler(tornado.web.RequestHandler):
    def prepare(self):
        self.user = self.get_argument("user")
        self.user = "safe"

    def get(self):
        os.system(self.user)


class OverwrittenInGetHandler(tornado.web.RequestHandler):
    def prepare(self):
        self.user = self.get_argument("user")

    def get(self):
        self.user = "safe"
        os.system(self.user)


class NonSourceMethodHandler(tornado.web.RequestHandler):
    def get_value(self):
        return "safe"

    def prepare(self):
        self.user = self.get_value()

    def get(self):
        os.system(self.user)


class SiblingHandler(tornado.web.RequestHandler):
    user = "safe"

    def get(self):
        os.system(self.user)


class PlainClass:
    def get_argument(self, name):
        return "safe"

    def prepare(self):
        self.user = self.get_argument("user")

    def get(self):
        os.system(self.user)
