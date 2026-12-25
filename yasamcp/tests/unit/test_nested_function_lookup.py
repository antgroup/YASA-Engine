from pathlib import Path

import pytest

from yasa_mcp.service.code_search_service import _find_nearest_function_from_rows
from yasa_mcp.tools.ast_grep.ast.ast_grep_module import FuncInfo, Location
from yasa_mcp.tools.ast_grep.util.realtime_common import find_nearest_function


@pytest.mark.parametrize(("hit", "expected"), [
    (4, "inner"),
    (6, "outer"),
    (15, "outer"),
    (21, "outer"),
    (26, None),
    (29, "next"),
])
def test_enclosing_function_takes_precedence_over_nearby_lines(hit, expected):
    rows = [
        {"name": "outer", "start_line": 1, "end_line": 20},
        {"name": "inner", "start_line": 3, "end_line": 5},
        {"name": "next", "start_line": 30, "end_line": 35},
    ]
    result = _find_nearest_function_from_rows(rows, [1, 3, 30], hit)
    assert (result["name"] if result else None) == expected


def test_realtime_outermost_lookup_skips_finished_siblings():
    def function(name, start, end):
        loc = Location(Path("module.py"), start, 0, end, 0)
        return FuncInfo(name, name, name + "()", loc)

    outer = function("outer", 1, 20)
    first = function("first", 3, 5)
    second = function("second", 8, 10)
    funcs = [outer, first, second]
    starts = [1, 3, 8]
    assert find_nearest_function(funcs, starts, 9) is second
    assert find_nearest_function(funcs, starts, 9, prefer_outermost=True) is outer
    assert find_nearest_function(funcs, starts, 21) is outer


@pytest.mark.anyio
async def test_cached_nested_snippet_uses_outer_function(tmp_path, monkeypatch):
    from unittest.mock import MagicMock

    from yasa_mcp.service import code_search_service as service
    from yasa_mcp.tools.ripgrep.ripgrep_module import FileLineResult

    context = MagicMock(project_path=tmp_path)
    context.get_tool.return_value.search_keyword_with_line.return_value = [
        FileLineResult(file_path=tmp_path / "module.py", line=15)
    ]
    processor = MagicMock()
    processor.for_files.return_value.search_files.return_value = [
        dict(file_path="module.py", start_line=start, end_line=end, start_column=0,
             end_column=0, function_fqn=name, function_signature=name + "()")
        for name, start, end in [("outer", 1, 20), ("inner", 3, 5)]
    ]
    monkeypatch.setattr(service, "_get_codegraph_repo_or_warn", lambda ctx: object())
    monkeypatch.setattr(service, "FunctionAnalysisProcessor", processor)
    monkeypatch.setattr(service, "extract_annotations", lambda *args: ([], []))

    result = await service.get_function_by_code(context, "needle")
    assert [fn.function_fqn for fn in result.results] == ["outer"]
