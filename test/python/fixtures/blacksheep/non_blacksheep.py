import os


def get(path):
    def decorator(fn):
        return fn
    return decorator


class Controller:
    pass


@get("/fake/{item_id}")
def fake_handler(item_id: str, request):
    os.system(request.query["q"])
    eval(item_id)
    return item_id


class FakeController(Controller):
    @get("/fake-ctrl/{cid}")
    def show(self, cid: str):
        eval(cid)
        return cid
