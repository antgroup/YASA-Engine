import ssl
import requests
import urllib.request


def tp_branch_merge_flag(url, cond):
    if cond:
        flag = False
    else:
        flag = True
    return requests.get(url, verify=flag)


def tn_branch_early_exit(url, cond):
    ctx = ssl.create_default_context()
    if cond:
        ctx.check_hostname = False
        return None
    return urllib.request.urlopen(url, context=ctx)


def tn_unreachable_after_return(url):
    return None
    requests.get(url, verify=False)


def tn_try_non_throwing_except_ignored(url):
    try:
        flag = True
    except ValueError:
        flag = False
    return requests.get(url, verify=flag)


def tp_try_return_expr_may_throw(url, raw):
    try:
        flag = False
        return int(raw)
    except ValueError:
        return requests.get(url, verify=flag)


def tp_ternary_verify_flag(url, cond):
    flag = False if cond else True
    return requests.get(url, verify=flag)


def tp_loop_call(urls):
    for url in urls:
        requests.get(url, verify=False)


def tp_try_except_opts(url):
    opts = {"verify": True}
    try:
        opts = {"verify": False}
        raise RuntimeError("boom")
    except RuntimeError:
        return requests.get(url, **opts)


def tn_try_finally_restore(url):
    ctx = ssl.create_default_context()
    try:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    finally:
        ctx.check_hostname = True
    return urllib.request.urlopen(url, context=ctx)


def tp_try_nested_def_isolation(url):
    try:
        def helper():
            return 1

        helper()
        raise RuntimeError("fail")
    except RuntimeError:
        return requests.get(url, verify=False)


def tp_conditional_session_alias(url, cond):
    s1 = requests.Session()
    s2 = requests.Session()
    if cond:
        active = s1
    else:
        active = s2
    active.verify = False
    s1.get(url)
    s2.get(url)


def tn_unreachable_after_try_return_finally(url):
    try:
        return None
    finally:
        print("cleanup")
    requests.get(url, verify=False)


def tn_unreachable_after_finally_return(url):
    try:
        x = 1
    finally:
        return None
    requests.get(url, verify=False)


def tp_nested_try_finally_propagates(url, raw):
    flag = True
    try:
        try:
            flag = False
            return int(raw)
        finally:
            print("inner")
    except ValueError:
        return requests.get(url, verify=flag)


def tp_nested_typed_except_unmatched(url, raw):
    flag = True
    try:
        try:
            flag = False
            return int(raw)
        except KeyError:
            pass
    except ValueError:
        return requests.get(url, verify=flag)


def tn_nested_finally_return_swallows(url, raw):
    flag = True
    try:
        try:
            flag = False
            return int(raw)
        finally:
            return None
    except ValueError:
        return requests.get(url, verify=flag)


def tp_nested_cond_return_outer_finally(url, cond):
    flag = True
    try:
        try:
            if cond:
                flag = False
                return None
        finally:
            print("inner")
    finally:
        requests.get(url, verify=flag)


def tn_nested_finally_restores_for_outer_finally(url, cond):
    flag = True
    try:
        try:
            if cond:
                flag = False
                return None
        finally:
            flag = True
    finally:
        requests.get(url, verify=flag)


def tp_cond_init_var_may_throw_unbound(url, cond):
    if cond:
        x = True
    try:
        y = x
    except UnboundLocalError:
        return requests.get(url, verify=False)
    return y


def tn_definite_bound_simple_assign(url):
    x = True
    try:
        y = x
    except UnboundLocalError:
        return requests.get(url, verify=False)
    return y


def tp_except_cond_return_same_finally(url, raw, cond):
    flag = True
    try:
        int(raw)
    except ValueError:
        if cond:
            flag = False
            return None
    finally:
        requests.get(url, verify=flag)


def tp_except_throw_same_finally(url, raw):
    flag = True
    try:
        int(raw)
    except ValueError:
        flag = False
        raise RuntimeError("boom")
    finally:
        requests.get(url, verify=flag)
