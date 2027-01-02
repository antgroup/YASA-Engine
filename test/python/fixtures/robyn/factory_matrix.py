import os
from robyn import Robyn, SubRouter

app = Robyn(__file__)

unused_a = SubRouter(__file__, prefix="/ua")
active_a = SubRouter(__file__, prefix="/aa")
unused_b = SubRouter(__file__, prefix="/ub")
active_b = SubRouter(__file__, prefix="/ab")
unused_c = SubRouter(__file__, prefix="/uc")
unused_d = SubRouter(__file__, prefix="/ud")


def shared_factory_fwd(target):
    @target.get("/fwd")
    def fwd_ep(request):
        os.system(request.query_params.get("cmd"))

    def never_called_inner(r):
        @r.get("/inner-never")
        def inner_never_ep(request):
            os.system(request.query_params.get("cmd"))


def shared_factory_rev(target):
    @target.get("/rev")
    def rev_ep(request):
        os.system(request.query_params.get("cmd"))


def shared_factory_dup(target):
    @target.get("/dup")
    def dup_ep(request):
        os.system(request.query_params.get("cmd"))


def shared_factory_none(target):
    @target.get("/none")
    def none_ep(request):
        os.system(request.query_params.get("cmd"))


def rec_direct(target, n):
    if n > 0:
        rec_direct(target, n - 1)


def rec_a(target, n):
    if n > 0:
        rec_b(target, n - 1)


def rec_b(target, n):
    if n > 0:
        rec_a(target, n - 1)


shared_factory_fwd(unused_a)
shared_factory_fwd(active_a)

shared_factory_rev(active_b)
shared_factory_rev(unused_b)

shared_factory_dup(active_a)
shared_factory_dup(active_a)

shared_factory_none(unused_c)
shared_factory_none(unused_d)

rec_direct(active_a, 2)
rec_a(active_a, 2)

app.include_router(active_a)
app.include_router(active_b)
