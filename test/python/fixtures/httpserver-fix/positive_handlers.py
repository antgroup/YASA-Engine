import http.server
import http.server as hs
import os
from http.server import BaseHTTPRequestHandler
from http.server import BaseHTTPRequestHandler as ReqHandler

from base_handler import BaseApiHandler


class SafeObject:
    path = "/safe"


class DirectHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        os.system(self.path)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8")
        os.system(body)

    def do_PUT(self):
        os.system(self.headers.get("X-Cmd"))

    def do_DELETE(self):
        os.system(self.command)

    def helper(self):
        os.system(self.path)

    def do_HEAD(self):
        os.system("ls")


class MultiLevelHandler(BaseApiHandler):
    def do_GET(self):
        os.system(self.path)


class QualifiedHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        os.system(self.path)


class AliasedHandler(hs.SimpleHTTPRequestHandler):
    def do_GET(self):
        os.system(self.path)


class AliasClassHandler(ReqHandler):
    def do_GET(self):
        os.system(self.path)


class RfileAliasHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = 128
        rfile = self.rfile
        data = rfile.read(length).decode("utf-8")
        os.system(data)


class HelperCallerHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        target = self.read_request_path()
        os.system(target)

    def read_request_path(self):
        return self.path

    def do_POST(self):
        self.safe_overwrite_helper()

    def safe_overwrite_helper(self):
        self.path = "/safe"
        os.system(self.path)


class BranchHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        flag = os.getpid() % 2 == 0
        if flag:
            self = SafeObject()
        os.system(self.path)

    def do_POST(self):
        flag = os.getpid() % 2 == 0
        if flag:
            self.path = "/safe-a"
        else:
            self.path = "/safe-b"
        os.system(self.path)

    def do_PUT(self):
        flag = os.getpid() % 2 == 0
        if flag:
            rfile = self.rfile
        else:
            rfile = self.rfile
        data = rfile.readline(128).decode("utf-8")
        os.system(data)

    def do_DELETE(self):
        if os.getpid() % 2 == 0:
            cmd = "safe"
        else:
            cmd = self.path
        os.system(cmd)


class ExtraSourcesHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        os.system(self.request_version)

    def do_POST(self):
        os.system(self.raw_requestline.decode("utf-8"))

    def do_PUT(self):
        os.system(self.rfile.readline(128).decode("utf-8"))

    def do_DELETE(self):
        lines = self.rfile.readlines(128)
        os.system(lines[0].decode("utf-8"))
