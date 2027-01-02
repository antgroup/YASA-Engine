def loads(data):
    return data


class Unpickler:
    def __init__(self, stream):
        self.stream = stream

    def load(self):
        return self.stream
