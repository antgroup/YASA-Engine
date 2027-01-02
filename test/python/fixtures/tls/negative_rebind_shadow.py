import requests
import ssl


class FakeClient:
    def get(self, url, verify=False):
        return (url, verify)


class FakeSsl:
    def _create_unverified_context(self):
        return object()


def shadowed_requests_rebind(url):
    requests = FakeClient()
    return requests.get(url, verify=False)


def shadowed_ssl_rebind():
    ssl = FakeSsl()
    return ssl._create_unverified_context()
