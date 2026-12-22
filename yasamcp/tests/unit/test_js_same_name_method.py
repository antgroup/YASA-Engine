import pytest

from yasa_mcp.tools.ast_grep.search.client import AstSearchClient


@pytest.mark.parametrize("suffix", [".js", ".ts"])
def test_method_named_after_class_has_its_own_fqn(tmp_path, suffix):
    path = tmp_path / ("sample" + suffix)
    path.write_text("class Box { Box() {} open() {} }", encoding="utf-8")
    client = AstSearchClient()
    cls, = client.find_all_classes_by_name("javascript", path, "Box", tmp_path)
    methods = client.extract_function_defs("javascript", path, tmp_path)
    assert cls.fqn == "sample.Box"
    assert [m.fqn for m in methods] == ["sample.Box.Box", "sample.Box.open"]


def test_static_method_named_after_class(tmp_path):
    path = tmp_path / "sample.js"
    path.write_text("class Factory { static Factory() {} }", encoding="utf-8")
    method, = AstSearchClient().extract_function_defs("javascript", path, tmp_path)
    assert method.fqn == "sample.Factory.Factory"


def test_anonymous_class_field_does_not_repeat_its_binding(tmp_path):
    path = tmp_path / "sample.js"
    path.write_text("class Outer { Item = class { run() {} }; }", encoding="utf-8")
    cls, = AstSearchClient().find_all_classes_by_name("javascript", path, "Item", tmp_path)
    assert cls.fqn == "sample.Outer.Item"
