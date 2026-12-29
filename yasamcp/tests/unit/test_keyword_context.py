"""Keyword context sizing across the service, CLI and MCP."""

import asyncio
import json
from unittest.mock import Mock

import pytest
from click.testing import CliRunner

from yasa_mcp.bin import tools_service, yasa_client
from yasa_mcp.service import code_search_service
from yasa_mcp.tools.ripgrep.ripgrep_module import FileLineResult


@pytest.fixture
def context(tmp_path, monkeypatch):
    path = tmp_path / "notes.txt"
    path.write_text("\n".join(str(i) for i in range(1, 14)), encoding="utf8")
    ctx = Mock(project_path=tmp_path)
    ctx.is_cache_ready.return_value = True
    hits = [FileLineResult(file_path=path, line=i) for i in (1, 7, 13)]
    ctx.get_tool.return_value.search_keyword_with_line.return_value = hits
    monkeypatch.setattr(yasa_client, "_setup_global_config", lambda: None)
    monkeypatch.setattr(yasa_client, "load_project", Mock())
    monkeypatch.setattr(tools_service, "get_project_context", lambda path: ctx)
    return ctx


def invoke(*args):
    return CliRunner().invoke(yasa_client.cli, ["keywords", "match", "-p", ".", "-j", *args])


@pytest.mark.parametrize(("options", "expected"), [
    ([], "2\n3\n4\n5\n6\n7\n8\n9\n10\n11\n12"),
    (["-C", "0"], "7"),
    (["--context", "1"], "6\n7\n8"),
    (["-C", "2", "-A", "0"], "5\n6\n7"),
    (["--before-context", "0", "-C", "2"], "7\n8\n9"),
    (["-B", "1", "--after-context", "3"], "6\n7\n8\n9\n10"),
])
def test_cli_context_precedence_and_match_numbers(context, options, expected):
    result = invoke(*options)
    assert result.exit_code == 0, result.exception
    snippets = json.loads(result.output)["results"][0]["matches"]
    assert [item["line"] for item in snippets] == [1, 7, 13]
    assert snippets[1]["content"] == expected


def test_service_clips_at_both_file_boundaries(context):
    page = asyncio.run(code_search_service.get_file_by_keyword(
        context, "match", before_context=2, after_context=1,
    ))
    first, _, last = page.results[0].matches
    assert first.content == "1\n2"
    assert last.content == "11\n12\n13"


def test_full_file_output_is_unchanged(context):
    result = invoke("--detail", "full", "-C", "0")
    assert result.exit_code == 0, result.exception
    item, = json.loads(result.output)["results"][0]["matches"]
    assert item["content"].splitlines() == [str(i) for i in range(1, 14)]


@pytest.mark.parametrize("option", ["-C", "-B", "-A"])
def test_negative_context_rejected_before_project_load(context, option):
    assert invoke(option, "-1").exit_code == 2
    yasa_client.load_project.assert_not_called()


def test_mcp_zero_context(context, monkeypatch):
    from yasa_mcp import server

    monkeypatch.setattr(server, "get_project_context", lambda path: context)
    tool = server.get_file_by_keyword
    result = asyncio.run(getattr(tool, "fn", tool)(
        ctx=None, project_path=".", keyword="match", before_context=0, after_context=0,
    ))
    assert [m.content for m in result.results[0].matches] == ["1", "7", "13"]
