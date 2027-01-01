"""Realtime function lookup must not pre-truncate raw file hits."""
from pathlib import Path
import shutil
from types import SimpleNamespace

import pytest

from yasa_mcp.service.realtime import realtime_code_search_service as service
from yasa_mcp.tools.ripgrep.ripgrep_tool import RipgrepTool


@pytest.fixture
def project(tmp_path, monkeypatch):
    binary = shutil.which("rg")
    if not binary:
        pytest.skip("ripgrep not installed")
    local_rg = tmp_path / "rg"
    shutil.copy2(binary, local_rg)
    tool = RipgrepTool(SimpleNamespace(rg_bin=local_rg))
    # Real ripgrep results; set caller-visible ordering deterministically so the
    # regression tests do not depend on ripgrep's parallel directory traversal.
    def sorted_hits(*args, **kwargs):
        return sorted(tool.search_keyword_with_line(*args, **kwargs), key=lambda hit: (str(hit.file_path), hit.line))
    monkeypatch.setattr(service, "get_ripgrep_tool", lambda: SimpleNamespace(search_keyword_with_line=sorted_hits))
    root = tmp_path / "project"
    root.mkdir()
    return root, tool


def test_realtime_continues_past_comments_and_extracts_real_function(project):
    root, _ = project
    for i in range(5):
        (root / f"{i:02d}.py").write_text("# needle\n", encoding="utf-8")
    (root / "05.py").write_text("def wanted():\n    return 'needle'\n", encoding="utf-8")
    result = service.realtime_get_function_by_code(root, "python", "needle", max_results=1)
    assert len(result) == 1
    assert result[0].file_path == "05.py"
    assert "wanted" in result[0].function_fqn


def test_realtime_result_order_independent_of_rg_order(project, monkeypatch):
    root, tool = project
    for name in ["a", "b", "c"]:
        (root / f"{name}.py").write_text(f"def {name}():\n    return 'needle'\n", encoding="utf-8")
    def reversed_hits(*args, **kwargs):
        return sorted(tool.search_keyword_with_line(*args, **kwargs), key=lambda hit: (str(hit.file_path), hit.line), reverse=True)
    monkeypatch.setattr(service, "get_ripgrep_tool", lambda: SimpleNamespace(search_keyword_with_line=reversed_hits))
    result = service.realtime_get_function_by_code(root, "python", "needle", max_results=1)
    assert [item.file_path for item in result] == ["a.py"]
