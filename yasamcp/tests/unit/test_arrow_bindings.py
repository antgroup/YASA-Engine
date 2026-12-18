import pytest

from yasa_mcp.tools.ast_grep.search.client import AstSearchClient


@pytest.mark.parametrize(("source", "name", "signature"), [
    ("const inc = x => x + 1", "inc", "inc(x)"),
    ("const current = () => state", "current", "current()"),
    ("exports.run = value => value", "run", "run(value)"),
    ("const fn = function named(x) { return x }", "named", "named(x)"),
])
def test_bound_function_identity(tmp_path, source, name, signature):
    file = tmp_path / "sample.js"
    file.write_text(source)
    client = AstSearchClient()
    functions = client.find_functions_by_name("javascript", file, name, tmp_path)
    assert [(fn.name, fn.fqn, fn.signature) for fn in functions] == [
        (name, "sample." + name, signature)
    ]


def test_unbound_arrow_is_not_named_after_its_parameter(tmp_path):
    file = tmp_path / "sample.js"
    file.write_text("items.map(item => item.id)")
    assert AstSearchClient().extract_function_defs("javascript", file, tmp_path) == []
