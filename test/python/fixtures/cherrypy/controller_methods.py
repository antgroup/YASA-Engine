import os
import pickle
import subprocess

import cherrypy
import requests


class Root:
    @cherrypy.expose
    def search(self, q, page="1"):
        os.system(q)
        return page

    @cherrypy.expose()
    def params_sub(self, **kwargs):
        cmd = cherrypy.request.params["k"]
        os.system(cmd)
        return "ok"

    @cherrypy.expose
    def params_get(self, **kwargs):
        cmd = cherrypy.request.params.get("cmd", "")
        os.popen(cmd)
        return "ok"

    @cherrypy.expose
    def headers_view(self):
        hdr = cherrypy.request.headers.get("X-Cmd", "")
        eval(hdr)
        return "ok"

    @cherrypy.expose
    def cookie_view(self):
        sid = cherrypy.request.cookie["sid"].value
        os.system(sid)
        return "ok"

    @cherrypy.expose
    @cherrypy.tools.json_in()
    def json_view(self):
        payload = cherrypy.request.json
        requests.post(payload["url"])
        return "ok"

    @cherrypy.expose
    def body_view(self):
        # Raw request body stream requires non-form Content-Type or process_request_body=False at runtime.
        raw = cherrypy.request.body.read()
        pickle.loads(raw)
        return "ok"

    @cherrypy.expose
    def query_view(self, **kwargs):
        qs = cherrypy.request.query_string
        os.popen(qs)
        return "ok"

    @cherrypy.expose
    def path_view(self):
        p = cherrypy.request.path_info
        open(p, "r")
        return "ok"

    @cherrypy.expose
    def request_line_view(self):
        # Static taint check from raw HTTP request line string to command sink.
        rl = cherrypy.request.request_line
        os.system(rl)
        return "ok"

    @cherrypy.expose
    def remote_ip_view(self):
        ip = cherrypy.request.remote.ip
        subprocess.run(["ping", "-c", "1", ip])
        return "ok"

    def unexposed_helper(self, cmd):
        os.system(cmd)
        return cmd


root = Root()
cherrypy.tree.mount(root, "/app")
