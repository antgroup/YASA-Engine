import os


def expose(fn):
    return fn


class FakeController:
    @expose
    def fake_handler(self, cmd):
        os.system(cmd)
        return cmd


def standalone_exposed_attr(cmd):
    os.system(cmd)
    return cmd


standalone_exposed_attr.exposed = True
