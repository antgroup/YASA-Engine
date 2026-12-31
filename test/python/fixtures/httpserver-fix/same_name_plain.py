import os


class Handler:
    def __init__(self):
        self.path = "/safe"

    def do_GET(self):
        os.system(self.path)
