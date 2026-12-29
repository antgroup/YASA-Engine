"""Caller summaries operate on returned call sites, preserving query limits."""

import json
from unittest.mock import AsyncMock, Mock

import pytest
from click.testing import CliRunner

from yasa_mcp.bin import tools_service, yasa_client
from yasa_mcp.bin.caller_summary import summarize_callers
from yasa_mcp.service.models import CallSite, GetFunctionReferenceOutput, Location, YasaMcpResults


def reference(path, line, caller):
    return GetFunctionReferenceOutput(
        call_site=CallSite(file_path=path, line=line, content="private_call()"),
        location=Location(file_path="definition.py", start_line=1, start_column=0,
                          end_line=2, end_column=1),
        function_fqn=caller, content="private_body",
    )


def page(*refs, truncated=False):
    return YasaMcpResults(results=list(refs), total_count=len(refs), truncated=truncated)


def test_group_by_call_site_and_order_by_frequency_then_path():
    rows = page(reference("c.py", 7, "c"), reference("b.py", 4, "b"),
                reference("a.py", 3, "a"), reference("c.py", 6, "c"))
    result = summarize_callers(rows)
    assert [row.file_path for row in result.results] == ["c.py", "a.py", "b.py"]
    assert result.results[0].lines == [6, 7]
    assert result.results[0].callers == ["c"]
    assert result.total_count == 3 and rows.total_count == 4


def test_references_on_one_line_count_separately():
    rows = page(reference("app.py", 8, "z.run"), reference("app.py", 8, "a.run"))
    item, = summarize_callers(rows).results
    assert item.lines == [8] and item.reference_count == 2
    assert item.callers == ["a.run", "z.run"]


def test_unavailable_metadata_does_not_drop_a_reference():
    item, = summarize_callers(page(reference("app.py", 0, ""))).results
    assert item.lines == [] and item.callers == [] and item.reference_count == 1


def test_preserve_truncation_and_empty_page():
    result = summarize_callers(page(truncated=True))
    assert result.results == [] and result.total_count == 0 and result.truncated


@pytest.fixture
def query(monkeypatch):
    monkeypatch.setattr(yasa_client, "_setup_global_config", lambda: None)
    monkeypatch.setattr(yasa_client, "load_project", Mock())
    monkeypatch.setattr(tools_service, "get_project_context", lambda path: Mock())
    call = AsyncMock(return_value=page(reference("view.py", 5, "app.view"),
                                       reference("view.py", 10, "app.view")))
    monkeypatch.setattr(tools_service.callgraph_service, "get_reference_by_function", call)
    return call


def invoke(*options):
    result = CliRunner().invoke(yasa_client.cli, ["callers", "save", "-p", ".", *options])
    assert result.exit_code == 0, result.exception
    return result.output


def test_cli_text_omits_source(query):
    output = invoke("--by-file", "--max-results", "0")
    assert "view.py" in output and "references=2" in output
    assert "lines: 5, 10" in output and "callers: app.view" in output
    assert "private" not in output and "definition.py" not in output
    query.assert_awaited_once()
    assert query.await_args.kwargs["max_results"] == 0


def test_cli_json_summarizes_only_requested_page(query):
    output = json.loads(invoke("--by-file", "-j", "--offset", "4", "--max-results", "2"))
    assert output["total_count"] == 1
    assert output["results"] == [
        {"file_path": "view.py", "reference_count": 2, "lines": [5, 10], "callers": ["app.view"]},
    ]
    args = query.await_args.kwargs
    assert args["offset"] == 4 and args["max_results"] == 2 and "by_file" not in args


def test_default_json_keeps_individual_references(query):
    output = json.loads(invoke("-j"))
    assert output["total_count"] == 2
    assert output["results"][0]["call_site"]["line"] == 5
    assert query.await_args.kwargs["max_results"] == 10
