import os
import tornado.web


class KwargRouteHandler(tornado.web.RequestHandler):
    def get(self):
        os.system(self.get_argument("cmd"))


app = tornado.web.Application(debug=True, handlers=[("/kw", KwargRouteHandler)])
