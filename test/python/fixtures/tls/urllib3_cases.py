import ssl
import urllib3


def tp_pool_manager_str():
    return urllib3.PoolManager(cert_reqs="CERT_NONE")


def tp_https_pool_ssl_const():
    return urllib3.HTTPSConnectionPool("example.com", 443, cert_reqs=ssl.CERT_NONE)


def tp_pool_manager_var():
    req = "CERT_NONE"
    return urllib3.PoolManager(cert_reqs=req)


def tp_https_pool_pos11():
    return urllib3.HTTPSConnectionPool(
        "example.com",
        443,
        False,
        1,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        "CERT_NONE",
    )


def tn_pool_manager_required():
    return urllib3.PoolManager(cert_reqs="CERT_REQUIRED")


def tn_pool_manager_default():
    return urllib3.PoolManager()


def tn_https_pool_ssl_required():
    return urllib3.HTTPSConnectionPool("example.com", 443, cert_reqs=ssl.CERT_REQUIRED)
