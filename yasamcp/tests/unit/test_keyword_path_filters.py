"""Path filters for keyword results in the service, CLI and MCP tool."""

import asyncio
import json
from unittest.mock import Mock

import pytest
from click.testing import CliRunner

from yasa_mcp.bin import tools_service, yasa_client
from yasa_mcp.service import code_search_service
from yasa_mcp.tools.ripgrep.ripgrep_module import FileLineResult


FILES = [
    "00.md", "src/App.py", "src/lib/app.py", "src/lib/test_app.py",
    "src/main.ts", "src/tests/check.ts", "tests/app.py",
]


@pytest.fixture
def context(tmp_path):
    ctx = Mock(project_path=tmp_path)
    ctx.is_cache_ready.return_value = True
    hits = []
    for name in reversed(FILES):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("TODO\nFIXME\n", encoding="utf-8")
        hits.append(FileLineResult(file_path=path, line=1))
    hits.append(FileLineResult(file_path=tmp_path / "src/App.py", line=2))
    tool = ctx.get_tool.return_value
    tool.search_keyword_with_line.return_value = hits
    tool.search_keywords_with_line.return_value = hits
    return ctx


def query(ctx, keyword="TODO", **kwargs):
    return asyncio.run(code_search_service.get_file_by_keyword(ctx, keyword, **kwargs)).results


@pytest.mark.parametrize(("include", "exclude", "expected"), [
    (None, None, FILES),
    ([], [], FILES),
    (["app.py"], None, ["src/lib/app.py", "tests/app.py"]),
    (["src/*.py"], ["test_*.py"], ["src/App.py", "src/lib/app.py"]),
    (["*.ts", "*.md"], ["src/tests/*"], ["00.md", "src/main.ts"]),
    (None, ["*.py", "*.ts"], ["00.md"]),
    (["src/*"], ["src/*"], []),
    (["*.java"], None, []),
    (["[Aa]pp.p?"], ["tests/*"], ["src/App.py", "src/lib/app.py"]),
])
def test_filter_scope_and_precedence(context, include, exclude, expected):
    rows = query(context, include_globs=include, exclude_globs=exclude)
    assert [row.file_path for row in rows] == expected


def test_page_uses_filtered_files_and_keeps_all_matching_lines(context):
    rows = query(context, include_globs=["src/*.py", "App.py"], max_results=1)
    assert [row.file_path for row in rows] == ["src/App.py"]
    assert [m.line for m in rows[0].matches] == [1, 2]
    page = query(context, include_globs=["src/*.py"], offset=1, max_results=1)
    assert [row.file_path for row in page] == ["src/lib/app.py"]


def test_full_detail_reads_only_selected_page(context, monkeypatch):
    read = Mock(return_value="full text")
    monkeypatch.setattr(code_search_service.file_util, "get_file_content", read)
    rows = query(context, ["TODO", "FIXME"], use_regex=True, detail_level="full",
                 exclude_globs=["*.md", "*.py"], max_results=1)
    read.assert_called_once_with(context.project_path / "src/main.ts")
    assert rows[0].matches[0].content == "full text"
    context.get_tool.return_value.search_keywords_with_line.assert_called_once()


def test_cli_repeated_filters_reach_service(context, monkeypatch):
    monkeypatch.setattr(yasa_client, "_setup_global_config", lambda: None)
    monkeypatch.setattr(yasa_client, "load_project", Mock())
    monkeypatch.setattr(tools_service, "get_project_context", lambda path: context)
    result = CliRunner().invoke(yasa_client.cli, [
        "keywords", "TODO", "FIXME", "-p", str(context.project_path), "-j",
        "--include", "src/*.py", "--include", "src/*.ts",
        "--exclude", "src/tests/*", "--exclude", "test_*.py",
    ])
    assert result.exit_code == 0, result.output
    assert [r["file_path"] for r in json.loads(result.output)["results"]] == [
        "src/App.py", "src/lib/app.py", "src/main.ts",
    ]


def test_mcp_keyword_filters(context, monkeypatch):
    from yasa_mcp import server

    monkeypatch.setattr(server, "get_project_context", lambda path: context)
    tool = server.get_file_by_keyword
    call = getattr(tool, "fn", tool)
    result = asyncio.run(call(
        ctx=None, project_path=str(context.project_path), keyword="TODO",
        include_globs=["*.ts"], exclude_globs=["src/tests/*"],
    ))
    assert [row.file_path for row in result.results] == ["src/main.ts"]
