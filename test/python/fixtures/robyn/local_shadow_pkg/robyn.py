class Robyn:
    def __init__(self, file):
        self.file = file

    def get(self, path):
        def deco(fn):
            return fn
        return deco


class Request:
    pass
