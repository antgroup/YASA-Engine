import os
from robyn import Request


def cross_route_handler(request: Request, cmd):
    os.system(cmd)
