import os


def deep_chain_view(request):
    cmd = request.params.get("cmd")
    os.system(cmd)
    return {"ok": True}
