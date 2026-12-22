import pytest
from ast_grep_py import SgRoot

from yasa_mcp.service.realtime.realtime_callgraph_service import _extract_arg_count


@pytest.mark.parametrize(
    ("language", "kind", "source", "expected"),
    [
        ("java", "method_invocation", "class A { void f() { g(/* id */ 1, // key\n 2); } }", 2),
        ("java", "object_creation_expression", "class A { B b = new B(/* default */); }", 0),
        ("javascript", "call_expression", "g(1, /* options */ {flag: true})", 2),
        ("python", "call", "g(1, # note\n 2)", 2),
        ("python", "call", "g('# literal', f(1, 2))", 2),
    ],
)
def test_count_arguments_ignoring_comments(language, kind, source, expected):
    call = SgRoot(source, language).root().find(kind=kind)
    assert _extract_arg_count(call, language) == expected
