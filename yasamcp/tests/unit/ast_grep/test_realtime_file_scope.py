"""实时查询在提取函数前检查真实路径。"""

import os
from pathlib import Path
from unittest.mock import patch

import pytest

from yasa_mcp.core.cache_status import CacheStatusMask
from yasa_mcp.core.context import YasaMcpContext
from yasa_mcp.core.enums import Language
from yasa_mcp.service import code_search_service
from yasa_mcp.service.realtime import realtime_code_search_service as realtime


@pytest.fixture
def project(tmp_path: Path) -> Path:
    root = tmp_path / "project"
    (root / "src").mkdir(parents=True)
    for name in ("first", "second"):
        (root / "src" / f"{name}.py").write_text(f"def {name}():\n    pass\n", encoding="utf-8")
    (root / "note.txt").write_text("plain text", encoding="utf-8")
    sibling = tmp_path / "project-other"
    sibling.mkdir()
    (sibling / "other.py").write_text("def other():\n    pass\n", encoding="utf-8")
    return root


@pytest.mark.parametrize("absolute", [False, True])
def test_exact_path_must_stay_in_project(project: Path, absolute: bool) -> None:
    inside = Path("src/first.py")
    outside = Path("../project-other/other.py")
    if absolute:
        inside = project / inside
        outside = (project / outside).resolve()

    with patch.object(realtime, "get_ast_client") as client:
        extract = client.return_value.extract_function_defs
        extract.return_value = []
        assert realtime.realtime_get_function_by_file(project, "python", str(outside)) == []
        extract.assert_not_called()
        realtime.realtime_get_function_by_file(project, "python", str(inside))
        extract.assert_called_once_with("python", project / "src/first.py", project)


@pytest.mark.parametrize(
    ("query", "regex"),
    [("", False), (".", True), ("(", True), ("note.txt", False), ("missing.py", False),
     ("invalid\x00.py", False), ([], True)],
)
def test_no_valid_candidate_skips_ast(project: Path, query: str | list[str], regex: bool) -> None:
    with patch.object(realtime, "get_ast_client") as client:
        assert realtime.realtime_get_function_by_file(project, "python", query, regex) == []
        client.return_value.extract_function_defs.assert_not_called()


@pytest.mark.parametrize("regex", [False, True])
def test_links_are_checked_before_ast_and_deduplicated(project: Path, regex: bool) -> None:
    target = project / "src/first.py"
    sibling = project.parent / "project-other"
    (project / "ok.py").symlink_to(target)
    (project / "external.py").symlink_to(sibling / "other.py")
    (project / "external-dir").symlink_to(sibling, target_is_directory=True)
    (project / "broken.py").symlink_to(project / "missing.py")
    (project / "loop.py").symlink_to(project / "loop.py")
    (project / "wrong.py").symlink_to(project / "note.txt")
    queries = [
        "ok.py", "external.py", "external-dir/other.py", "broken.py",
        "loop.py", "wrong.py", "src/first.py",
    ]
    if regex:
        queries = [r"^[^/]+\.py$", r"first\.py$", r"^external-dir/"]

    with patch.object(realtime, "get_ast_client") as client:
        extract = client.return_value.extract_function_defs
        extract.return_value = []
        realtime.realtime_get_function_by_file(project, "python", queries, regex)
        extract.assert_called_once_with("python", target, project)


@pytest.mark.parametrize("regex", [False, True])
def test_single_link_to_outside_never_reaches_ast(project: Path, regex: bool) -> None:
    (project / "link.py").symlink_to(project.parent / "project-other/other.py")
    query = r"^link\.py$" if regex else "link.py"
    with patch.object(realtime, "get_ast_client") as client:
        assert realtime.realtime_get_function_by_file(project, "python", query, regex) == []
        client.return_value.extract_function_defs.assert_not_called()


def test_scan_scope_depends_on_selector(project: Path) -> None:
    other = project / "other"
    other.mkdir()
    (other / "extra.py").touch()
    first = project / "src/first.py"
    with patch("os.scandir", wraps=os.scandir) as scan:
        assert realtime._collect_files_by_extension(project, (".py",), ["src/first.py"]) == [first]
        assert realtime._collect_files_by_extension(project, (".py",), "(", True) == []
        scan.assert_not_called()

        assert realtime._collect_files_by_extension(project, (".py",), r"^src/first", True) == [first]
        assert [Path(call.args[0]) for call in scan.call_args_list] == [project, project / "src"]
        scan.reset_mock()

        matches = realtime._collect_files_by_extension(project, (".py",), ["first", "extra"], True)
        assert matches == [other / "extra.py", first]
        assert scan.call_count == 3


@pytest.mark.parametrize("pattern", [r"^src/first|other", r"^src/?other", r"^src/*other", r"^src/{0,1}other"])
def test_regex_with_alternatives_or_optional_slash_keeps_root_matches(project: Path, pattern: str) -> None:
    root_file = project / "srcother.py"
    root_file.touch()
    assert root_file in realtime._collect_files_by_extension(project, (".py",), pattern, True)


@pytest.mark.anyio
@pytest.mark.parametrize("regex", [False, True])
async def test_repo_query_paginates_valid_files_once(project: Path, regex: bool) -> None:
    alias = project.parent / "alias"
    alias.symlink_to(project, target_is_directory=True)
    context = YasaMcpContext(
        project_path=alias, languages=[Language.PYTHON], cache_status=CacheStatusMask.REPO,
    )
    queries = ["src/second.py", "../project-other/other.py", "src/first.py", "./src/first.py"]
    if regex:
        queries = [r"^src/.*\.py$", r"first\.py$"]
    page = await code_search_service.get_function_by_file(
        context, queries, use_regex=regex, detail_level="full", offset=1, max_results=1,
    )
    assert [item.file_path for item in page.results] == ["src/second.py"]
    assert "def second()" in page.results[0].content
