import pytest

from yasa_mcp.tools.ast_grep.search.client import AstSearchClient


@pytest.mark.parametrize(
    ("suffix", "params", "expected"),
    [
        (".ts", "cb: (x: number) => string, n=1", "cb: (x: number) => string, n = 1"),
        (".js", "fn=x=>x", "fn = x=>x"),
        (".js", "ok=a === b, diff=a != b", "ok = a === b, diff = a != b"),
        (".js", "ok=a >= b, low=a <= b", "ok = a >= b, low = a <= b"),
        (".ts", "n:number=1", "n: number = 1"),
    ],
)
def test_parameter_operators(tmp_path, suffix, params, expected):
    path = tmp_path / ("sample" + suffix)
    path.write_text(f"function run({params}) {{}}", encoding="utf-8")
    funcs = AstSearchClient().extract_function_defs("javascript", path, tmp_path)
    assert [fn.signature for fn in funcs if fn.name == "run"] == [f"run({expected})"]
