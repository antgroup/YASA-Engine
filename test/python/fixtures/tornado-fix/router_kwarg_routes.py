import os
import tornado.routing
import tornado.web


class RuleRouterKwargHandler(tornado.web.RequestHandler):
    def get(self):
        os.system(self.get_argument("cmd"))


inner_app = tornado.web.Application(handlers=[("/rr", RuleRouterKwargHandler)])
router = tornado.routing.RuleRouter(
    rules=[tornado.routing.Rule(tornado.routing.PathMatches("/rr"), inner_app)]
)
