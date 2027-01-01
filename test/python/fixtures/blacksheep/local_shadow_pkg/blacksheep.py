class Application:
    def __init__(self, router=None):
        self.router = router or Router()


class Router:
    def get(self, pattern):
        def decorator(fn):
            return fn
        return decorator

    def add_get(self, pattern, handler):
        return handler


class Request:
    query = {}


def get(pattern):
    def decorator(fn):
        return fn
    return decorator
