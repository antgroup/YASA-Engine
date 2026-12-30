class SafeRequest:
    data = "safe"


class Flask:
    def __init__(self, name):
        self.name = name

    def route(self, rule):
        def decorator(fn):
            return fn

        return decorator


request = SafeRequest()
