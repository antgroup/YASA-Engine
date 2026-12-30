"""列表关键字按字面量搜索，字符串保留正则开关。"""

from pathlib import Path
import shutil

import pytest

from yasa_mcp.core.cache_status import CacheStatusMask
from yasa_mcp.core.context import YasaMcpContext
from yasa_mcp.service import code_search_service
from yasa_mcp.tools.ripgrep.ripgrep_bin_layout import RipGrepBinaryLayout
from yasa_mcp.tools.ripgrep.ripgrep_tool import RipgrepTool


@pytest.fixture
def ripgrep_tool() -> RipgrepTool:
    executable = shutil.which("rg")
    if executable is None:
        pytest.skip("需要 PATH 中存在 ripgrep，验证真实文件匹配")
    return RipgrepTool(RipGrepBinaryLayout(root_path=Path(executable).parent))


@pytest.fixture
def keyword_context(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ripgrep_tool: RipgrepTool
) -> YasaMcpContext:
    files = {
        "a.go": "paramsPool\nhttp.Dir\nNew = func\n",
        "b.go": "ByName\nhttpXDir\n",
        "c.go": "(\nCleanPath\n",
        "d.go": "no match\n",
    }
    for name, content in files.items():
        (tmp_path / name).write_text(content, encoding="utf-8")
    monkeypatch.setattr(YasaMcpContext, "get_tool", lambda self, name: ripgrep_tool)
    return YasaMcpContext(project_path=tmp_path, cache_status=CacheStatusMask.REPO)


@pytest.mark.anyio
@pytest.mark.parametrize("detail_level", ["summary", "full", "minimal"])
@pytest.mark.parametrize(
    ("keywords", "expected_files"),
    [
        (["paramsPool"], ["a.go"]),
        (["paramsPool", "ByName"], ["a.go", "b.go"]),
        (["http.Dir"], ["a.go"]),
        (["paramsPool", "("], ["a.go", "c.go"]),
        (["(", "paramsPool"], ["a.go", "c.go"]),
        (["("], ["c.go"]),
        (["paramsPool", r"New\s*=\s*func"], ["a.go"]),
        ([r"New\s*=\s*func"], []),
        (["paramsPool", "paramsPool", "http.Dir"], ["a.go"]),
        (["NONEXISTENT_AAA", "NONEXISTENT_BBB"], []),
        ([], []),
    ],
)
async def test_keyword_lists_ignore_regex(
    keyword_context: YasaMcpContext,
    keywords: list[str],
    expected_files: list[str],
    detail_level: str,
) -> None:
    regex_result = await code_search_service.get_file_by_keyword(
        keyword_context, keywords, use_regex=True, detail_level=detail_level,
    )
    literal_result = await code_search_service.get_file_by_keyword(
        keyword_context, keywords, use_regex=False, detail_level=detail_level,
    )

    assert regex_result.model_dump() == literal_result.model_dump()
    assert [item.file_path for item in regex_result.results] == expected_files


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("keyword", "use_regex", "expected_files"),
    [
        ("http.Dir", True, ["a.go", "b.go"]),
        ("http.Dir", False, ["a.go"]),
        (r"New\s*=\s*func", True, ["a.go"]),
        (r"New\s*=\s*func", False, []),
        ("(CleanPath)", True, ["c.go"]),
        ("(", True, []),
        ("(", False, ["c.go"]),
    ],
)
async def test_string_keyword_keeps_existing_regex_behavior(
    keyword_context: YasaMcpContext,
    keyword: str,
    use_regex: bool,
    expected_files: list[str],
) -> None:
    result = await code_search_service.get_file_by_keyword(
        keyword_context, keyword, use_regex=use_regex,
    )

    assert [item.file_path for item in result.results] == expected_files


@pytest.mark.anyio
async def test_keyword_list_keeps_unique_lines_and_file_pagination(
    keyword_context: YasaMcpContext,
) -> None:
    keywords = ["paramsPool", "params", "ByName", "("]
    all_results = await code_search_service.get_file_by_keyword(
        keyword_context, keywords, use_regex=True, max_results=0,
    )
    page = await code_search_service.get_file_by_keyword(
        keyword_context, keywords, use_regex=True, offset=1, max_results=1,
    )

    assert [item.file_path for item in all_results.results] == ["a.go", "b.go", "c.go"]
    assert [match.line for match in all_results.results[0].matches] == [1]
    assert [item.file_path for item in page.results] == ["b.go"]


@pytest.mark.parametrize("use_regex", [False, True])
def test_internal_ripgrep_batch_combines_strings_without_tuple_error(
    keyword_context: YasaMcpContext, ripgrep_tool: RipgrepTool, use_regex: bool,
) -> None:
    matches = ripgrep_tool.search_keywords_with_line(
        keyword_context.project_path, ["http.Dir", "paramsPool"], use_regex=use_regex,
    )

    expected_hits = {("a.go", 1), ("a.go", 2)}
    if use_regex:
        expected_hits.add(("b.go", 2))
    assert {(match.file_path.name, match.line) for match in matches} == expected_hits
