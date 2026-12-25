from yasa_mcp.tools.ast_grep.search.client import AstSearchClient


def methods(tmp_path, source):
    path = tmp_path / "example.py"
    path.write_text(source)
    classes = AstSearchClient().find_all_classes_by_name("python", path, "Service", tmp_path)
    return [[m.name for m in cls.methods] for cls in classes]


def test_decorated_method_appears_once(tmp_path):
    assert methods(tmp_path, "class Service:\n    @staticmethod\n    def load(): pass") == [["load"]]


def test_inner_definitions_do_not_leak_into_method_summary(tmp_path):
    source = """class Service:
    def load(self):
        def helper(): pass
    class Inner:
        def private(self): pass
    def save(self): pass
"""
    assert methods(tmp_path, source) == [["load", "save"]]


def test_each_matching_class_has_its_own_methods(tmp_path):
    source = """class Service:
    def first(self): pass
class Service:
    def second(self): pass
"""
    assert methods(tmp_path, source) == [["first"], ["second"]]


def test_method_under_conditional_still_belongs_to_class(tmp_path):
    source = "class Service:\n    if enabled:\n        def load(self): pass"
    assert methods(tmp_path, source) == [["load"]]
