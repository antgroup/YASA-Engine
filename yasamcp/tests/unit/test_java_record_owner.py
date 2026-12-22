from yasa_mcp.tools.ast_grep.search.client import AstSearchClient


def _names(tmp_path, source):
    path = tmp_path / "Types.java"
    path.write_text(source, encoding="utf-8")
    funcs = AstSearchClient().extract_function_defs("java", path, tmp_path)
    return [fn.fqn for fn in funcs]


def test_same_method_on_different_records(tmp_path):
    source = """
        package demo;
        record User(int id) { void save() {} }
        record Order(int id) { void save() {} }
    """
    assert _names(tmp_path, source) == ["demo.User.save", "demo.Order.save"]


def test_nested_record(tmp_path):
    source = "class Outer { record Entry(int n) { int size() { return n; } } }"
    assert _names(tmp_path, source) == ["Outer.Entry.size"]


def test_class_inside_record(tmp_path):
    source = "record Box(int n) { static class Helper { void run() {} } }"
    assert _names(tmp_path, source) == ["Box.Helper.run"]


def test_regular_class(tmp_path):
    assert _names(tmp_path, "class Box { void run() {} }") == ["Box.run"]
