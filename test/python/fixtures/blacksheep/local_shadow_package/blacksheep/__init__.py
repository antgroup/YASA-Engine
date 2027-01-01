class Application:
    def __init__(self, router=None):
        self.router = router


class Request:
    query = {}


def get(pattern):
    def decorator(fn):
        return fn
    return decorator
