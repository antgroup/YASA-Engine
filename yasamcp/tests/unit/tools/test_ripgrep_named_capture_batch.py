"""Real ripgrep regression for independently valid selectors with shared capture names."""
from pathlib import Path
import shutil
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from yasa_mcp.core.exceptions import InvalidToolError
from yasa_mcp.tools.ripgrep.ripgrep_tool import RipgrepTool


@pytest.fixture
def tool(tmp_path):
    binary = shutil.which("rg")
    if binary is None:
        pytest.skip("ripgrep not installed")
    # command_util makes binaries executable; use an isolated writable copy.
    target = tmp_path / "rg"
    shutil.copy2(binary, target)
    return RipgrepTool(SimpleNamespace(rg_bin=target))


def test_duplicate_named_capture_returns_union_without_duplicate_lines(tool, tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    (root / "a.txt").write_text("foo\nbar\nfoobar\nBAR\n", encoding="utf-8")
    (root / "b.txt").write_text("bar\nfoo\n", encoding="utf-8")
    patterns = ["(?P<word>foo)", "(?P<word>bar)"]
    independently = {
        (hit.file_path, hit.line, hit.content)
        for pattern in patterns
        for hit in tool.search_keyword_with_line(root, pattern, use_regex=True)
    }
    batch = tool.search_keywords_with_line(root, patterns, use_regex=True)
    assert {(hit.file_path, hit.line, hit.content) for hit in batch} == independently
    assert len(batch) == len(independently) == 5
    assert [(hit.file_path, hit.line) for hit in batch] == sorted(
        (hit.file_path, hit.line) for hit in batch
    )


def test_regular_batch_retains_one_project_search(tool, tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    (root / "a.txt").write_text("FOO\nbar\nBAR\n", encoding="utf-8")
    with patch.object(tool, "search_keyword_with_line", wraps=tool.search_keyword_with_line) as search:
        result = tool.search_keywords_with_line(root, ["(?i)foo", "bar"], use_regex=True)
        assert [hit.line for hit in result] == [1, 2]
        assert search.call_count == 1


def test_invalid_single_selector_does_not_fallback(tool, tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    (root / "a.txt").write_text("foo", encoding="utf-8")
    with patch.object(tool, "search_keyword_with_line", wraps=tool.search_keyword_with_line) as search:
        with pytest.raises(InvalidToolError, match="Invalid ripgrep regex selector"):
            tool.search_keywords_with_line(root, ["(?P<word>foo)", "("], use_regex=True)
        assert search.call_count == 0


def test_unrelated_tool_failure_is_not_retried(tool, tmp_path):
    with patch.object(tool, "search_keyword_with_line", side_effect=InvalidToolError("disk read failed")) as search:
        with pytest.raises(InvalidToolError, match="disk read failed"):
            tool.search_keywords_with_line(tmp_path, ["foo", "bar"], use_regex=True)
        assert search.call_count == 1


def test_malformed_pair_cannot_balance_each_other(tool, tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    (root / "a.txt").write_text("foo", encoding="utf-8")
    with pytest.raises(InvalidToolError, match="Invalid ripgrep regex selector"):
        tool.search_keywords_with_line(root, ["(", ")"], use_regex=True)


def test_original_issue_single_and_multiple_regex_list(tool, tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    (root / "a.txt").write_text("foo\nbar\na.b\naxb\n", encoding="utf-8")
    assert [hit.line for hit in tool.search_keywords_with_line(root, ["foo"], use_regex=True)] == [1]
    assert [hit.line for hit in tool.search_keywords_with_line(root, ["foo", "bar"], use_regex=True)] == [1, 2]
    assert [hit.line for hit in tool.search_keywords_with_line(root, ["foo", "a.b"])] == [1, 3]
