def get(url, verify=False):
    return (url, verify)


class Client:
    def __init__(self, verify=False):
        self.verify = verify


def use_unrelated(url):
    get(url, verify=False)
    Client(verify=False)


def use_rebound_locals(url):
    requests = Client()
    requests.verify = False
    ssl = Client()
    ssl.check_hostname = False
    return (requests, ssl)
