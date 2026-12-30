class _FakeEtree:
    class XMLParser:
        def __init__(self, resolve_entities=True):
            self.resolve_entities = resolve_entities

    @staticmethod
    def fromstring(raw, parser=None):
        return raw


etree = _FakeEtree()
