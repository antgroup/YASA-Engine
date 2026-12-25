from unittest.mock import MagicMock

import pytest

from yasa_mcp.service import code_search_service as cached
from yasa_mcp.service.realtime import realtime_code_search_service as realtime
from yasa_mcp.tools.ast_grep.ast.ast_grep_module import FuncInfo, Location
from yasa_mcp.tools.ripgrep.ripgrep_module import FileLineResult


@pytest.fixture
def hits(tmp_path):
    # max_results=1 admits five candidate files. Only the last hit is in a function.
    return [
        FileLineResult(file_path=tmp_path / f"{i}.py", line=1) for i in range(5)
    ] + [FileLineResult(file_path=tmp_path / "4.py", line=20)]


@pytest.mark.anyio
async def test_cached_search_keeps_later_lines_in_last_file(tmp_path, monkeypatch, hits):
    context = MagicMock(project_path=tmp_path)
    context.get_tool.return_value.search_keyword_with_line.return_value = hits
    processor = MagicMock()
    processor.for_files.return_value.search_files.return_value = [{
        "function_fqn": "run", "function_signature": "run()", "file_path": "4.py",
        "start_line": 19, "start_column": 0, "end_line": 21, "end_column": 0,
    }]
    monkeypatch.setattr(cached, "_get_codegraph_repo_or_warn", lambda ctx: object())
    monkeypatch.setattr(cached, "FunctionAnalysisProcessor", processor)
    monkeypatch.setattr(cached, "extract_annotations", lambda *args: ([], []))

    result = await cached.get_function_by_code(context, "needle", max_results=1)
    assert [item.function_fqn for item in result.results] == ["run"]


def test_realtime_search_keeps_later_lines_in_last_file(tmp_path, monkeypatch, hits):
    tool = MagicMock()
    tool.search_keyword_with_line.return_value = hits
    client = MagicMock()
    loc = Location(tmp_path / "4.py", 19, 0, 21, 0)
    client.extract_function_defs.side_effect = lambda lang, path, root: (
        [FuncInfo("run", "run", "run()", loc)] if path == loc.file_path else []
    )
    monkeypatch.setattr(realtime, "get_ripgrep_tool", lambda: tool)
    monkeypatch.setattr(realtime, "get_ast_client", lambda: client)
    monkeypatch.setattr(realtime, "funcinfo_to_function_def_output", lambda fn, *a, **kw: fn)

    result = realtime.realtime_get_function_by_code(tmp_path, "python", "needle", max_results=1)
    assert [fn.fqn for fn in result] == ["run"]


def test_realtime_page_is_independent_of_ripgrep_order(tmp_path, monkeypatch, hits):
    tool = MagicMock()
    tool.search_keyword_with_line.return_value = list(reversed(hits))
    client = MagicMock()
    client.extract_function_defs.side_effect = lambda lang, path, root: [
        FuncInfo(path.stem, path.stem, "run()", Location(path, 1, 0, 2, 0))
    ]
    monkeypatch.setattr(realtime, "get_ripgrep_tool", lambda: tool)
    monkeypatch.setattr(realtime, "get_ast_client", lambda: client)
    monkeypatch.setattr(realtime, "funcinfo_to_function_def_output", lambda fn, *a, **kw: fn)

    result = realtime.realtime_get_function_by_code(tmp_path, "python", "needle", offset=1, max_results=1)
    assert [fn.fqn for fn in result] == ["1"]
