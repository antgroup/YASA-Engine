import io
import os
from http.server import BaseHTTPRequestHandler


class SafeObject:
    path = "/safe"


class FileStore:
    def __init__(self):
        self.path = "/safe"

    def run(self):
        os.system(self.path)


class HeaderReader:
    def __init__(self):
        self.headers = {"X-Test": "safe"}

    def run(self):
        os.system(self.headers.get("X-Test"))


class CommandRunner:
    def __init__(self):
        self.command = "echo safe"

    def run(self):
        os.system(self.command)


class StreamReader:
    def __init__(self):
        self.rfile = io.BytesIO(b"safe")

    def run(self):
        data = self.rfile.read().decode("utf-8")
        os.system(data)


def standalone_reader(rfile):
    data = rfile.read().decode("utf-8")
    os.system(data)


class HandlerRebindAndOverwrite(BaseHTTPRequestHandler):
    def do_GET(self):
        self = SafeObject()
        os.system(self.path)

    def do_POST(self):
        self.path = "/safe"
        os.system(self.path)

    def do_PUT(self):
        self.rfile = io.BytesIO(b"safe")
        data = self.rfile.read().decode("utf-8")
        os.system(data)

    def do_DELETE(self):
        rfile = io.BytesIO(b"safe")
        data = rfile.read().decode("utf-8")
        os.system(data)

    def do_PATCH(self):
        def inner(self):
            os.system(self.path)

        return inner(SafeObject())
