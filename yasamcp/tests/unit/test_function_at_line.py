"""Line-based function lookup on cached and realtime projects."""

import asyncio
import json
from unittest.mock import Mock

import pytest
from click.testing import CliRunner

from yasa_mcp.bin import tools_service, yasa_client
from yasa_mcp.core.cache_status import CacheStatusMask
from yasa_mcp.service import code_search_service as service


def row(name, first, last):
    return dict(function_fqn=name, function_signature=f"{name}()", file_path="orders.py",
                start_line=first, end_line=last, start_column=0, end_column=1)


@pytest.fixture
def cached(tmp_path, monkeypatch):
    ctx = Mock(project_path=tmp_path)
    ctx.is_cache_ready.return_value = True
    proc = Mock()
    proc.search_file.return_value = [
        row("early", 1, 2), row("outer", 5, 20), row("inner", 9, 11), row("later", 21, 30),
    ]
    monkeypatch.setattr(service, "get_codegraph_repository", lambda ctx: Mock())
    monkeypatch.setattr(service.FunctionAnalysisProcessor, "for_file", Mock(return_value=proc))
    monkeypatch.setattr(service, "extract_annotations", lambda *args: ([], []))
    return ctx, proc


@pytest.mark.parametrize(("line", "names"), [
    (1, ["early"]), (2, ["early"]), (4, []), (9, ["inner", "outer"]),
    (11, ["inner", "outer"]), (12, ["outer"]), (31, []),
])
def test_inclusive_ranges_and_gaps(cached, line, names):
    ctx, _ = cached
    result = asyncio.run(service.get_function_by_file(ctx, "orders.py", line=line))
    assert [f.function_fqn for f in result.results] == names


def test_cached_pagination_and_source_loading_follow_line_filter(cached, monkeypatch):
    ctx, proc = cached
    read = Mock(return_value="selected body")
    monkeypatch.setattr(service.file_util, "get_file_content_by_location", read)
    result = asyncio.run(service.get_function_by_file(
        ctx, "orders.py", line=10, offset=1, max_results=1, detail_level="full",
    ))
    proc.search_file.assert_called_once_with(limit=0, offset=0)
    item, = result.results
    assert item.function_fqn == "outer" and item.content == "selected body"
    read.assert_called_once_with(ctx.project_path, item.location)


def test_cli_realtime_lookup_beyond_first_page(tmp_path, monkeypatch):
    code = "".join(f"def fn{i}():\n    return {i}\n\n" for i in range(15))
    (tmp_path / "orders.py").write_text(code, encoding="utf8")
    ctx = Mock(project_path=tmp_path)
    ctx.is_cache_ready.side_effect = lambda mask: mask == CacheStatusMask.REPO
    ctx.get_project_main_language.return_value = "python"
    monkeypatch.setattr(tools_service, "get_project_context", lambda path: ctx)
    monkeypatch.setattr(yasa_client, "_setup_global_config", lambda: None)
    monkeypatch.setattr(yasa_client, "load_project", Mock())
    result = CliRunner().invoke(yasa_client.cli, [
        "func", "-p", str(tmp_path), "--file-path", "orders.py", "--line", "44",
        "--max-results", "1", "--detail", "full", "-j",
    ])
    assert result.exit_code == 0, result.exception
    item, = json.loads(result.output)["results"]
    assert item["function_fqn"].endswith("fn14") and "return 14" in item["content"]


@pytest.mark.parametrize("args", [
    ["--file-path", "a.py", "--line", "0"], ["--line", "2"],
    ["--file-path", "a.py", "--file-path", "b.py", "--line", "2"],
    ["--file-path", "a.py", "--line", "2", "--name", "send"],
    ["--file-path", ".*", "--line", "2", "--use-regex"],
])
def test_cli_requires_single_literal_file(args, monkeypatch):
    monkeypatch.setattr(yasa_client, "_setup_global_config", lambda: None)
    load = Mock()
    monkeypatch.setattr(yasa_client, "load_project", load)
    result = CliRunner().invoke(yasa_client.cli, ["func", "-p", ".", *args])
    assert result.exit_code == 2
    load.assert_not_called()


def test_mcp_nested_lookup(cached, monkeypatch):
    from yasa_mcp import server

    ctx, _ = cached
    monkeypatch.setattr(server, "get_project_context", lambda path: ctx)
    tool = server.get_function
    result = asyncio.run(getattr(tool, "fn", tool)(
        ctx=None, project_path=".", file_path=["orders.py"], line=10, max_results=1,
    ))
    assert [item.function_fqn for item in result.results] == ["inner"]
