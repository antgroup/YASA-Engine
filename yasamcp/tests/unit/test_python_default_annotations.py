import pytest

from yasa_mcp.tools.ast_grep.search.client import AstSearchClient


@pytest.mark.parametrize(("params", "expected"), [
    ("count: int = 1", [("count", "int")]),
    ("*, names: list[str] = None", [("names", "list[str]")]),
    ("key: str, limit: int = 2, flag=False", [("key", "str"), ("limit", "int")]),
    ("key: str, flag=False", [("key", "str")]),
])
def test_python_parameter_metadata(tmp_path, params, expected):
    path = tmp_path / "example.py"
    path.write_text(f"@task\ndef run({params}):\n    pass\n")
    fn, = AstSearchClient().extract_function_defs("python", path, tmp_path)
    assert [(a["parameter_name"], a["annotation"]) for a in fn.parameter_annotations] == expected
