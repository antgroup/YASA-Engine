import os
import tornado.web


class FakeHandler:
    def get_argument(self, name):
        return "cmd"

    def get(self):
        os.system(self.get_argument("cmd"))


class Application:
    def __init__(self, debug=False, handlers=None):
        self.debug = debug
        self.handlers = handlers or []


app_no_handlers = tornado.web.Application(debug=True)
app_local_fake = Application(debug=True, handlers=[("/fake", FakeHandler)])
