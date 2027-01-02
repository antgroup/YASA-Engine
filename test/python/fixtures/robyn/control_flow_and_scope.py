import os
from robyn import Robyn, Request

app = Robyn(__file__)


class SafeObj:
    body = "echo ok"
    query_params = {"cmd": "echo ok"}


class EmptySafe:
    pass


def may_raise():
    if os.environ.get("ERR"):
        raise ValueError("fail")
    return EmptySafe()


@app.get("/nested-no-shadow")
def nested_no_shadow(request: Request):
    def inner():
        request = SafeObj()
        return request.body

    eval(request.body)


@app.get("/closure-reads-outer")
def closure_reads_outer(request: Request):
    def inner():
        eval(request.body)

    inner()


@app.get("/closure-param-shadows")
def closure_param_shadows(request: Request):
    def inner(request):
        eval(request.body)

    inner(SafeObj())


@app.get("/closure-rebinds-inner")
def closure_rebinds_inner(request: Request):
    def inner():
        request = SafeObj()
        eval(request.body)

    inner()


@app.get("/single-branch-still-taints")
def single_branch_still_taints(request: Request):
    flag = os.environ.get("FLAG")
    if flag:
        request = SafeObj()
    else:
        pass
    os.system(request.query_params.get("cmd"))


@app.get("/loop-and-try")
def loop_and_try(request: Request):
    items = ["a", "b"]
    cmd = ""
    for _ in items:
        try:
            cmd = request.query_params.get("cmd")
        except Exception:
            fallback = "safe"
    os.system(cmd)


@app.get("/finally-zero-arg-call")
def finally_zero_arg_call(request: Request):
    try:
        request = may_raise()
    finally:
        eval(request.body)


@app.get("/finally-throw-before-shadow")
def finally_throw_before_shadow(request: Request, x: str):
    safe = EmptySafe()
    try:
        int(x)
        request = safe
    finally:
        eval(request.body)


@app.get("/finally-deterministic-shadow-safe")
def finally_deterministic_shadow_safe(request: Request):
    safe = EmptySafe()
    try:
        request = safe
    finally:
        eval(request.body)


@app.get("/finally-unconditional-overwrite-safe")
def finally_unconditional_overwrite_safe(request: Request, x: str):
    safe = EmptySafe()
    try:
        int(x)
    finally:
        request = safe
        eval(request.body)


@app.get("/finally-normal-continuation-safe")
def finally_normal_continuation_safe(request: Request, x: str):
    safe = EmptySafe()
    try:
        int(x)
        request = safe
    finally:
        pass
    eval(request.body)


@app.get("/finally-cond-init-local-unbound")
def finally_cond_init_local_unbound(request: Request):
    flag = os.environ.get("FLAG")
    if flag:
        maybe_safe = EmptySafe()
    try:
        request = maybe_safe
    finally:
        eval(request.body)


@app.get("/finally-det-unreach-except-safe")
def finally_det_unreach_except_safe(request: Request):
    safe = EmptySafe()
    try:
        request = safe
    except Exception:
        pass
    finally:
        eval(request.body)


@app.get("/finally-outer-det-nested-if-try-safe")
def finally_outer_det_nested_if_try_safe(request: Request):
    safe = EmptySafe()
    flag = os.environ.get("FLAG")
    if flag:
        try:
            request = safe
        finally:
            eval(request.body)


@app.get("/finally-outer-cond-nested-try-taints")
def finally_outer_cond_nested_try_taints(request: Request):
    flag = os.environ.get("FLAG")
    flag2 = os.environ.get("FLAG2")
    if flag:
        maybe_safe = EmptySafe()
    if flag2:
        try:
            request = maybe_safe
        finally:
            eval(request.body)


@app.get("/finally-outer-det-nested-throw-taints")
def finally_outer_det_nested_throw_taints(request: Request, x: str):
    safe = EmptySafe()
    flag = os.environ.get("FLAG")
    if flag:
        try:
            int(x)
            request = safe
        finally:
            eval(request.body)


@app.get("/sequential-rebind-safe")
def sequential_rebind_safe(request: Request):
    request = SafeObj()
    eval(request.body)


@app.get("/both-branches-shadow-safe")
def both_branches_shadow_safe(request: Request):
    flag = os.environ.get("FLAG")
    if flag:
        request = SafeObj()
    else:
        request = SafeObj()
    os.system(request.query_params.get("cmd"))


@app.get("/constant-safe")
def constant_safe(request: Request):
    cmd = "ls"
    os.system(cmd)


@app.get("/param-rebind-safe/:user_id")
def param_rebind_safe(user_id):
    user_id = "fixed"
    os.system(user_id)


@app.get("/early-return-shadow-safe")
def early_return_shadow_safe(request: Request):
    flag = os.environ.get("FLAG")
    if flag:
        return "early"
    else:
        request = SafeObj()
    eval(request.body)


@app.get("/untyped-bare-param-taints")
def untyped_bare_param_taints(x):
    os.system(x)
