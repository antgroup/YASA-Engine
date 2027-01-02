import ssl
import aiohttp


async def tp_connector_ssl_false():
    return aiohttp.TCPConnector(ssl=False)


async def tp_connector_verify_ssl_false():
    return aiohttp.TCPConnector(verify_ssl=False)


async def tp_session_get_ssl_false(url):
    async with aiohttp.ClientSession() as session:
        return await session.get(url, ssl=False)


async def tp_session_post_verify_ssl_false(url):
    async with aiohttp.ClientSession() as session:
        return await session.post(url, verify_ssl=False)


async def tp_session_with_unsafe_ctx_connector():
    unsafe_ctx = ssl.create_default_context()
    unsafe_ctx.check_hostname = False
    unsafe_ctx.verify_mode = ssl.CERT_NONE
    conn = aiohttp.TCPConnector(ssl=unsafe_ctx)
    async with aiohttp.ClientSession(connector=conn) as session:
        return session


async def tp_inline_unsafe_connector():
    async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=False)) as session:
        return session


async def tp_connector_legacy_ssl_context():
    unsafe_ctx = ssl._create_unverified_context()
    return aiohttp.TCPConnector(ssl_context=unsafe_ctx)


async def tp_connector_ssl_false_verify_true():
    return aiohttp.TCPConnector(ssl=False, verify_ssl=True)


async def tp_connector_ssl_true_verify_false():
    return aiohttp.TCPConnector(ssl=True, verify_ssl=False)


async def tp_connector_ssl_none_verify_false():
    return aiohttp.TCPConnector(ssl=None, verify_ssl=False)


async def tp_connector_ssl_false_ctx_none():
    return aiohttp.TCPConnector(ssl=False, ssl_context=None)


async def tp_connector_ssl_true_unsafe_ctx():
    unsafe_ctx = ssl._create_unverified_context()
    return aiohttp.TCPConnector(ssl=True, ssl_context=unsafe_ctx)


async def tn_connector_conflict_both_false():
    return aiohttp.TCPConnector(ssl=False, verify_ssl=False)


async def tn_connector_fingerprint_conflict():
    return aiohttp.TCPConnector(ssl=False, fingerprint=b"0123456789abcdef")


async def tn_connector_ssl_true():
    return aiohttp.TCPConnector(ssl=True)


async def tn_connector_safe_ctx():
    safe_ctx = ssl.create_default_context()
    return aiohttp.TCPConnector(ssl=safe_ctx)


async def tn_session_get_ssl_true(url):
    async with aiohttp.ClientSession() as session:
        return await session.get(url, ssl=True)
