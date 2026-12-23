from yasa_mcp.tools.ast_grep.search.client import AstSearchClient


def _children(tmp_path, source, name):
    path = tmp_path / "Types.java"
    path.write_text(source, encoding="utf-8")
    return AstSearchClient().find_subclasses("java", path, name, tmp_path)


def test_type_argument_is_not_a_parent(tmp_path):
    source = "class A extends Box<Item> {} class B extends Item {}"
    assert [c.name for c in _children(tmp_path, source, "Item")] == ["B"]


def test_nested_argument_is_not_an_interface(tmp_path):
    source = "class Store implements Sink<List<Item>>, Other {}"
    assert not _children(tmp_path, source, "Item")


def test_extended_interface_type_argument(tmp_path):
    assert not _children(tmp_path, "interface A extends Box<Item> {}", "Item")


def test_qualified_generic_parent_is_retained(tmp_path):
    source = "class A extends pkg.Box<Item> implements api.Sink<Item>, Other {}"
    cls, = _children(tmp_path, source, "Box")
    assert cls.superclass_name == "Box"
    assert cls.interface_names == ["Sink", "Other"]


def test_generic_direct_interface_is_retained(tmp_path):
    source = "class Store implements Sink<Item>, Other {}"
    assert [c.name for c in _children(tmp_path, source, "Sink")] == ["Store"]
