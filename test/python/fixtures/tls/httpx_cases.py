import ssl
import httpx


def tp_get_false(url):
    return httpx.get(url, verify=False)


def tp_stream_false(url):
    return httpx.stream("GET", url, verify=False)


def tp_with_client_false(url):
    with httpx.Client(verify=False) as client:
        return client.get(url)


def tp_async_client_unsafe_ctx():
    unverified_ctx = ssl._create_unverified_context()
    return httpx.AsyncClient(verify=unverified_ctx)


def tp_client_inline_unverified_ctx():
    return httpx.Client(verify=ssl._create_unverified_context())


def tn_get_true(url):
    return httpx.get(url, verify=True)


def tn_client_safe_ctx(url):
    safe_ctx = ssl.create_default_context()
    with httpx.Client(verify=safe_ctx) as client:
        return client.get(url)


def tn_client_method_ignores_verify(url):
    with httpx.Client() as client:
        return client.get(url, verify=False)


def tn_async_client_default():
    return httpx.AsyncClient()
