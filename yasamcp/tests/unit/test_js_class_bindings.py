import re

import pytest

from yasa_mcp.service.realtime.realtime_code_search_service import _class_pattern
from yasa_mcp.tools.ast_grep.search.client import AstSearchClient


@pytest.mark.parametrize("declaration", ["const", "let", "var"])
def test_variable_bound_class(tmp_path, declaration):
    source = f"{declaration} Box = class {{ open() {{}} }};"
    path = tmp_path / "api.js"
    path.write_text(source, encoding="utf-8")
    client = AstSearchClient()
    cls = client.find_class_by_name("javascript", path, "Box", tmp_path)
    assert cls is not None
    assert cls.fqn == "api.Box"
    assert [method.name for method in cls.methods] == ["open"]
    assert re.search(_class_pattern("Box", "javascript"), source)


def test_method_uses_class_binding(tmp_path):
    path = tmp_path / "api.ts"
    path.write_text("const Box = class { open() {} };", encoding="utf-8")
    fn, = AstSearchClient().extract_function_defs("javascript", path, tmp_path)
    assert fn.fqn == "api.Box.open"


def test_named_expression_keeps_internal_name(tmp_path):
    path = tmp_path / "api.js"
    path.write_text("const Alias = class Inner {};", encoding="utf-8")
    client = AstSearchClient()
    assert client.find_class_by_name("javascript", path, "Inner", tmp_path).fqn == "api.Inner"
    assert client.find_class_by_name("javascript", path, "Alias", tmp_path) is None
