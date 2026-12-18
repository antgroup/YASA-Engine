import pytest

from yasa_mcp.tools.ast_grep.search.client import AstSearchClient


@pytest.mark.parametrize("declaration", [
    "public <T> T first(T value)",
    "static <T extends Number> List<T> all(T value)",
    "public <T> void consume(T value)",
    "public String name()",
    "public Box(int n)",
])
def test_java_signature_includes_declared_type(tmp_path, declaration):
    path = tmp_path / "Box.java"
    path.write_text("class Box { " + declaration + " {} }")
    fn, = AstSearchClient().extract_function_defs("java", path, tmp_path)
    assert fn.signature == declaration
