import ssl
import urllib.request


def tp_unverified_urlopen(url):
    ctx = ssl._create_unverified_context()
    return urllib.request.urlopen(url, context=ctx)


def tp_inline_unverified_urlopen(url):
    return urllib.request.urlopen(url, context=ssl._create_unverified_context())


def tp_mutated_ctx_urlopen(url):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return urllib.request.urlopen(url, context=ctx)


def tp_mutated_ctx_unconsumed():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def tp_partial_restore_verify_mode_only(url):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.verify_mode = ssl.CERT_REQUIRED
    return urllib.request.urlopen(url, context=ctx)


def tp_ssl_dual_alias(url):
    ctx = ssl.create_default_context()
    alias = ctx
    alias.check_hostname = False
    alias.verify_mode = ssl.CERT_NONE
    return urllib.request.urlopen(url, context=ctx)


def tp_global_https_disable():
    ssl._create_default_https_context = ssl._create_unverified_context


def tp_proto_sslv2():
    return ssl.SSLContext(ssl.PROTOCOL_SSLv2)


def tp_proto_sslv3():
    return ssl.SSLContext(ssl.PROTOCOL_SSLv3)


def tp_proto_tlsv1():
    return ssl.SSLContext(ssl.PROTOCOL_TLSv1)


def tp_proto_tlsv1_1():
    return ssl.SSLContext(ssl.PROTOCOL_TLSv1_1)


def tp_wrap_socket_tlsv1(sock):
    return ssl.wrap_socket(sock, ssl_version=ssl.PROTOCOL_TLSv1)


def tp_wrap_socket_pos5(sock):
    return ssl.wrap_socket(sock, None, None, False, ssl.CERT_NONE, ssl.PROTOCOL_TLSv1_1)


def tp_proto_sslv23_unverified(url):
    ctx = ssl.SSLContext(ssl.PROTOCOL_SSLv23)
    return urllib.request.urlopen(url, context=ctx)


def tp_proto_tls_unverified(url):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS)
    return urllib.request.urlopen(url, context=ctx)


def tp_weak_min_tlsv1():
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1
    return ctx


def tp_weak_min_tlsv1_1():
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_1
    return ctx


def tp_weak_min_sslv3():
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.SSLv3
    return ctx


def tn_default_context_urlopen(url):
    ctx = ssl.create_default_context()
    return urllib.request.urlopen(url, context=ctx)


def tn_illegal_cert_none_with_hostname_true(url):
    ctx = ssl.create_default_context()
    ctx.verify_mode = ssl.CERT_NONE
    return urllib.request.urlopen(url, context=ctx)


def tn_check_hostname_true_auto_restores(url):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.check_hostname = True
    return urllib.request.urlopen(url, context=ctx)


def tn_unverified_context_restored(url):
    ctx = ssl._create_unverified_context()
    ctx.check_hostname = True
    return urllib.request.urlopen(url, context=ctx)


def tn_unverified_context_ctor_override(url):
    ctx = ssl._create_unverified_context(cert_reqs=ssl.CERT_REQUIRED, check_hostname=True)
    return urllib.request.urlopen(url, context=ctx)


def tn_proto_sslv23_verified(url):
    ctx = ssl.SSLContext(ssl.PROTOCOL_SSLv23)
    ctx.check_hostname = True
    return urllib.request.urlopen(url, context=ctx)


def tn_proto_tls_verified(url):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS)
    ctx.check_hostname = True
    return urllib.request.urlopen(url, context=ctx)


def tn_safe_protocols():
    c1 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c2 = ssl.create_default_context()
    c2.minimum_version = ssl.TLSVersion.TLSv1_2
    c3 = ssl.create_default_context()
    c3.minimum_version = ssl.TLSVersion.TLSv1_3
    return (c1, c2, c3)


def tn_upgraded_minimum_version():
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def tn_server_protocol_tls_server():
    return ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)


def tn_server_create_default_client_auth():
    return ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)


def tp_server_weak_min_version():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1
    return ctx


def tn_unknown_protocol_expr(proto):
    return ssl.SSLContext(proto)


def tn_server_explicit_check_hostname_false():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.check_hostname = False
    return ctx


def tn_server_explicit_cert_none():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def tn_server_purpose_client_auth_disable_hostname():
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.check_hostname = False
    return ctx


def tp_server_disable_and_weak_tlsv1():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1
    return ctx


def tp_client_legal_order_disable(url):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return urllib.request.urlopen(url, context=ctx)
