import os
import requests


def detail(request):
    cmd = request.params.get("cmd")
    os.system(cmd)
    return {"ok": True}


class CrossViews:
    def __init__(self, request):
        self.request = request

    def edit(self):
        url = self.request.headers.get("X-Target")
        requests.get(url)
        return {"ok": True}
