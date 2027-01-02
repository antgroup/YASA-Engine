import requests


def tp_direct_false(url):
    return requests.get(url, verify=False)


def tp_local_var(url):
    verify_flag = False
    return requests.post(url, verify=verify_flag)


def tp_dict_kwargs(url):
    opts = {"verify": False}
    return requests.put(url, **opts)


def tp_session_attr(url):
    session = requests.Session()
    session.verify = False
    return session.get(url)


def tp_session_verify_none_inherits(url):
    session = requests.Session()
    session.verify = False
    return session.get(url, verify=None)


def tp_session_remutated_after_get(url):
    session = requests.Session()
    session.get(url)
    session.verify = False
    return session


def tp_session_request_pos13(url):
    session = requests.Session()
    return session.request("GET", url, None, None, None, None, None, None, None, None, None, None, None, False)


def tp_chained_session(url):
    return requests.Session().delete(url, verify=False)


def tp_unconsumed_session():
    session = requests.Session()
    session.verify = False
    return session


def tp_attr_vs_str_var_collision():
    verify = "other"
    session = requests.Session()
    session.verify = False
    return (verify, session)


def tp_dict_update_and_alias_detach(url):
    opts = {}
    alias = opts
    opts.update({"verify": False})
    alias = {}
    return requests.get(url, **opts)


def tp_const_key_dict(url):
    k = "verify"
    opts = {k: False}
    return requests.get(url, **opts)


def tn_default(url):
    return requests.get(url)


def tn_explicit_true(url):
    return requests.get(url, verify=True)


def tn_ca_bundle(url):
    return requests.get(url, verify="/path/to/ca.pem")


def tn_dict_overwrite(url):
    opts = {"verify": False}
    opts["verify"] = True
    return requests.get(url, **opts)


def tn_dict_spread_override_literal(url):
    base = {"verify": False}
    return requests.get(url, **{**base, "verify": True})


def tn_dict_pop_and_clear(url):
    opts = {"verify": False}
    opts.pop("verify")
    requests.get(url, **opts)
    opts2 = {"verify": False}
    opts2.clear()
    return requests.get(url, **opts2)


def tn_duplicate_kw_conflict(url):
    opts = {"verify": False}
    return requests.get(url, verify=True, **opts)


def tn_deref_unknown_args(args):
    session = requests.Session()
    return session.request(*args, False)


def tn_session_call_override(url):
    session = requests.Session()
    session.verify = False
    return session.get(url, verify=True)


def tn_session_restored(url):
    session = requests.Session()
    session.verify = False
    session.verify = True
    return session.get(url)


def tp_indirect_none_var_inherits(url):
    opt = None
    session = requests.Session()
    session.verify = False
    return session.get(url, verify=opt)


def tp_indirect_none_kwargs_inherits(url):
    opt = None
    opts = {"verify": opt}
    session = requests.Session()
    session.verify = False
    return session.get(url, **opts)


def tn_indirect_true_var_overrides(url):
    opt = True
    session = requests.Session()
    session.verify = False
    return session.get(url, verify=opt)


def tp_chained_session_request_pos13(url):
    return requests.Session().request(
        "GET", url, None, None, None, None, None, None, None, None, None, None, None, False
    )


def tp_session_double_disable(url):
    session = requests.Session()
    session.verify = False
    session.get(url)
    session.verify = True
    session.verify = False
    return session
