"""Cached get_function_by_code must page actual functions, not raw hit files."""
from pathlib import Path
import shutil
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from yasa_mcp.core.cache_status import CacheStatusMask
from yasa_mcp.service import code_search_service
from yasa_mcp.tools.ripgrep.ripgrep_tool import RipgrepTool


def function_row(filename, name="run", start=1, end=2):
    return {
        "function_fqn": name, "function_signature": f"{name}()",
        "file_path": filename, "start_line": start, "start_column": 0,
        "end_line": end, "end_column": 0,
    }


@pytest.fixture
def cached_search(tmp_path, monkeypatch):
    binary = shutil.which("rg")
    if not binary:
        pytest.skip("ripgrep not installed")
    local_rg = tmp_path / "rg"
    shutil.copy2(binary, local_rg)
    root = tmp_path / "project"
    root.mkdir()
    ctx = MagicMock()
    ctx.project_path = root
    ctx.is_cache_ready.side_effect = lambda mask: mask in (CacheStatusMask.REPO, CacheStatusMask.ALL)
    ctx.get_tool.return_value = RipgrepTool(SimpleNamespace(rg_bin=local_rg))
    rows = {}
    queried = []
    repo = object()

    def for_files(repository, project_path, paths):
        assert repository is repo
        assert project_path == root
        queried.append(list(paths))
        processor = MagicMock()
        processor.search_files.return_value = [row for file in paths for row in rows.get(file, [])]
        return processor

    monkeypatch.setattr(code_search_service, "_get_codegraph_repo_or_warn", lambda _: repo)
    monkeypatch.setattr(code_search_service, "FunctionAnalysisProcessor", SimpleNamespace(for_files=for_files))
    monkeypatch.setattr(code_search_service, "extract_annotations", lambda *args: ([], []))
    return root, ctx, rows, queried


@pytest.mark.anyio
async def test_continue_past_hits_in_files_without_functions(cached_search):
    root, ctx, rows, _ = cached_search
    for i in range(5):
        (root / f"{i:02d}.py").write_text("# needle\n", encoding="utf-8")
    filename = "05.py"
    (root / filename).write_text("def wanted():\n    return 'needle'\n", encoding="utf-8")
    rows[filename] = [function_row(filename, "wanted")]
    result = await code_search_service.get_function_by_code(ctx, "needle", max_results=1)
    assert [item.function_fqn for item in result.results] == ["wanted"]


@pytest.mark.anyio
async def test_keep_later_hits_in_the_last_candidate_file(cached_search):
    root, ctx, rows, _ = cached_search
    for i in range(4):
        (root / f"{i:02d}.py").write_text("# needle\n", encoding="utf-8")
    filename = "04.py"
    (root / filename).write_text("# needle\n" + "\n" * 8 + "def wanted():\n    return 'needle'\n", encoding="utf-8")
    rows[filename] = [function_row(filename, "wanted", 10, 11)]
    result = await code_search_service.get_function_by_code(ctx, "needle", max_results=1)
    assert [item.function_fqn for item in result.results] == ["wanted"]


@pytest.mark.anyio
async def test_page_actual_unique_functions_across_bounded_file_batches(cached_search):
    root, ctx, rows, queried = cached_search
    for i in range(130):
        (root / f"{i:03d}.py").write_text("# needle\n", encoding="utf-8")
    for i in range(130, 133):
        filename = f"{i:03d}.py"
        name = f"function{i}"
        (root / filename).write_text(f"def {name}():\n    print('needle')\n    return 'needle'\n", encoding="utf-8")
        rows[filename] = [function_row(filename, name, 1, 3)]
    result = await code_search_service.get_function_by_code(ctx, "needle", offset=1, max_results=1)
    assert [item.function_fqn for item in result.results] == ["function131"]
    assert all(len(batch) <= 128 for batch in queried)
    assert len(queried) >= 2


@pytest.mark.anyio
async def test_small_page_does_not_query_rest_of_large_hit_set(cached_search):
    root, ctx, rows, queried = cached_search
    for i in range(20):
        filename = f"{i:02d}.py"
        name = f"function{i}"
        (root / filename).write_text(f"def {name}():\n    return 'needle'\n", encoding="utf-8")
        rows[filename] = [function_row(filename, name)]
    result = await code_search_service.get_function_by_code(ctx, "needle", max_results=1)
    assert [item.function_fqn for item in result.results] == ["function0"]
    assert len(queried) == 1
    assert len(queried[0]) == 5
