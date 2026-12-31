import os
from other_pkg import BaseHTTPRequestHandler


def register_handler(handler_cls):
    return handler_cls


class DecoyHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        os.system(self.path)


register_handler(DecoyHandler)
