"""Java overload selection must count parameters, not annotation arguments."""

import pytest

from yasa_mcp.service.realtime import realtime_callgraph_service as graph
from yasa_mcp.tools.ast_grep.ast.ast_grep_module import FuncInfo, Location
from yasa_mcp.tools.ast_grep.search.client import AstSearchClient


def test_resolve_annotated_overloads(tmp_path, monkeypatch):
    path = tmp_path / "Api.java"
    path.write_text(
        'class Api {\n'
        '    void send(int n) {}\n'
        '    void send(@Key("id") String id, int n) {}\n'
        '    void run() { send("a", 1); }\n'
        '}\n',
        encoding="utf-8",
    )
    # Only replace file discovery. Resolve against actual Java AST matches.
    monkeypatch.setattr(graph, "ripgrep_search_files", lambda *args, **kwargs: [path])
    target = graph._resolve_callee_definition(
        tmp_path, "java", "send", set(), caller_file=path, call_line=4,
        call_expr='send("a", 1)', arg_count=2,
    )
    assert target is not None
    assert target.location.start_line == 3


@pytest.mark.parametrize(
    ("declaration", "count", "variadic"),
    [
        ('@Audit("x") public void send() {}', 0, False),
        ('void send(@Key("x") String id, int n) {}', 2, False),
        ('Api(@Key("x") String id, int n) {}', 2, False),
        ('void send(@Key("x") String id, String... args) {}', 2, True),
        ('void send(@Key("...") String id) {}', 1, False),
        ("void send(Api this, int n) {}", 1, False),
        ("void send(Map<String, List<Integer>> data, int n) {}", 2, False),
    ],
)
def test_java_parameter_shape(tmp_path, declaration, count, variadic):
    path = tmp_path / "Api.java"
    path.write_text("class Api { " + declaration + " }", encoding="utf-8")
    client = AstSearchClient()
    full, = client.extract_function_defs("java", path, tmp_path)
    named, = client.find_functions_by_name("java", path, full.name, tmp_path)
    for fn in (full, named):
        assert graph._count_formal_params(fn) == count
        assert graph._has_varargs(fn) is variadic


def test_signature_fallback_without_an_ast(tmp_path):
    loc = Location(tmp_path / "Api.java", 1, 0, 1, 20)
    fn = FuncInfo("send", "Api.send", "void send(int n, String... args)", loc)
    assert graph._count_formal_params(fn) == 2
    assert graph._has_varargs(fn)
