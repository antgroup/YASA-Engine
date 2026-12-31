import os


def view_config(route_name=None):
    def decorator(fn):
        return fn
    return decorator


@view_config(route_name="fake_non_pyramid")
def fake_non_pyramid_view(request):
    os.system(request.params.get("cmd"))
    return {"ok": True}
